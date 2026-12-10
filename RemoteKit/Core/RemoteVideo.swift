import CoreMedia
import CoreVideo
import Foundation
import VideoToolbox

// A shared window's picture: HEVC (or H.264) from the hardware encoder on the host, decoded
// on the viewer. Low latency: real-time, no B-frames, a key frame whenever a viewer asks.

enum RemoteVideoError: Error { case encoderUnavailable(OSStatus), needsKeyframe, badBitstream, badParameterSets, tooLarge, decodeFailed(OSStatus) }

final class RemoteVideoEncoder {
    let window: UInt32
    let codec: RemoteCodec
    let width: Int, height: Int
    private var session: VTCompressionSession?
    private let output: (RemoteVideoFrame) -> Void

    /// The largest size that keeps the shape and fits `maxPixels`, even on both sides (the codecs want that).
    static func fitted(width: Int, height: Int, maxPixels: Int) -> (Int, Int) {
        let area = Double(max(1, width) * max(1, height))
        let scale = min(1, (Double(maxPixels) / area).squareRoot())
        func even(_ v: Double) -> Int { max(2, Int(v.rounded(.down)) & ~1) }
        return (even(Double(width) * scale), even(Double(height) * scale))
    }

    init(window: UInt32, codec: RemoteCodec = .hevc, width: Int, height: Int, fps: Int, bitrate: Int,
         output: @escaping (RemoteVideoFrame) -> Void) throws {
        self.window = window
        self.codec = codec
        self.width = width
        self.height = height
        self.output = output
        var s: VTCompressionSession?
        let type = codec == .hevc ? kCMVideoCodecType_HEVC : kCMVideoCodecType_H264
        let status = VTCompressionSessionCreate(allocator: nil, width: Int32(width), height: Int32(height), codecType: type,
                                                encoderSpecification: nil, imageBufferAttributes: nil, compressedDataAllocator: nil,
                                                outputCallback: nil, refcon: nil, compressionSessionOut: &s)
        guard status == noErr, let s else { throw RemoteVideoError.encoderUnavailable(status) }
        let props: [CFString: Any] = [
            kVTCompressionPropertyKey_RealTime: true,
            kVTCompressionPropertyKey_AllowFrameReordering: false,
            kVTCompressionPropertyKey_ProfileLevel: codec == .hevc ? kVTProfileLevel_HEVC_Main_AutoLevel : kVTProfileLevel_H264_High_AutoLevel,
            kVTCompressionPropertyKey_AverageBitRate: bitrate,
            kVTCompressionPropertyKey_ExpectedFrameRate: fps,
            kVTCompressionPropertyKey_MaxKeyFrameInterval: fps * 10,
            kVTCompressionPropertyKey_MaxKeyFrameIntervalDuration: 10,
            kVTCompressionPropertyKey_PrioritizeEncodingSpeedOverQuality: true,
        ]
        for (k, v) in props { VTSessionSetProperty(s, key: k, value: v as CFTypeRef) }
        VTCompressionSessionPrepareToEncodeFrames(s)
        session = s
    }

    deinit { invalidate() }

    func encode(_ image: CVPixelBuffer, time: CMTime, forceKeyframe: Bool = false) {
        guard let session else { return }
        let props = forceKeyframe ? [kVTEncodeFrameOptionKey_ForceKeyFrame: true] as CFDictionary : nil
        VTCompressionSessionEncodeFrame(session, imageBuffer: image, presentationTimeStamp: time, duration: .invalid,
                                        frameProperties: props, infoFlagsOut: nil) { [weak self] status, _, sample in
            guard status == noErr, let sample, let self, let frame = self.frame(from: sample) else { return }
            self.output(frame)
        }
    }

    /// Waits for every frame handed in so far.
    func flush() {
        guard let session else { return }
        VTCompressionSessionCompleteFrames(session, untilPresentationTimeStamp: .invalid)
    }

    func invalidate() {
        guard let session else { return }
        VTCompressionSessionInvalidate(session)
        self.session = nil
    }

    private func frame(from sample: CMSampleBuffer) -> RemoteVideoFrame? {
        guard let block = CMSampleBufferGetDataBuffer(sample), let format = CMSampleBufferGetFormatDescription(sample) else { return nil }
        var length = 0
        var pointer: UnsafeMutablePointer<CChar>?
        guard CMBlockBufferGetDataPointer(block, atOffset: 0, lengthAtOffsetOut: nil, totalLengthOut: &length, dataPointerOut: &pointer) == noErr,
              let pointer else { return nil }
        let data = Data(bytes: pointer, count: length)
        let attachments = CMSampleBufferGetSampleAttachmentsArray(sample, createIfNecessary: false) as? [[CFString: Any]]
        let keyframe = !(attachments?.first?[kCMSampleAttachmentKey_NotSync] as? Bool ?? false)
        let pts = CMSampleBufferGetPresentationTimeStamp(sample)
        let micros = pts.isValid ? UInt64(max(0, pts.seconds * 1_000_000)) : 0
        return RemoteVideoFrame(window: window, codec: codec, keyframe: keyframe, width: UInt16(clamping: width), height: UInt16(clamping: height),
                                timestamp: micros, parameterSets: keyframe ? Self.parameterSets(format, codec) : [], data: data)
    }

    private static func parameterSets(_ format: CMFormatDescription, _ codec: RemoteCodec) -> [Data] {
        var count = 0
        let get: (Int, UnsafeMutablePointer<UnsafePointer<UInt8>?>, UnsafeMutablePointer<Int>, UnsafeMutablePointer<Int>?) -> OSStatus = {
            codec == .hevc
                ? CMVideoFormatDescriptionGetHEVCParameterSetAtIndex(format, parameterSetIndex: $0, parameterSetPointerOut: $1, parameterSetSizeOut: $2,
                                                                     parameterSetCountOut: $3, nalUnitHeaderLengthOut: nil)
                : CMVideoFormatDescriptionGetH264ParameterSetAtIndex(format, parameterSetIndex: $0, parameterSetPointerOut: $1, parameterSetSizeOut: $2,
                                                                     parameterSetCountOut: $3, nalUnitHeaderLengthOut: nil)
        }
        var p: UnsafePointer<UInt8>?
        var size = 0
        guard get(0, &p, &size, &count) == noErr else { return [] }
        var sets: [Data] = []
        for i in 0..<count {
            guard get(i, &p, &size, nil) == noErr, let p else { return [] }
            sets.append(Data(bytes: p, count: size))
        }
        return sets
    }
}

/// Turns frames from the host back into pictures. Everything about a frame is checked before the
/// system decoder sees it: its size, its parameter sets, and that its NAL lengths add up exactly.
/// Used from one queue at a time (the viewer's decode queue), hence `@unchecked Sendable`.
final class RemoteVideoDecoder: @unchecked Sendable {
    static let maxDimension = 8192
    private let output: (CVPixelBuffer) -> Void
    private var session: VTDecompressionSession?
    private var format: CMVideoFormatDescription?
    private var sets: [Data] = []

    init(output: @escaping (CVPixelBuffer) -> Void) { self.output = output }
    deinit { reset() }

    func reset() {
        if let session { VTDecompressionSessionInvalidate(session) }
        session = nil
        format = nil
        sets = []
    }

    /// The NAL units' 4-byte lengths must cover the data exactly, none empty.
    static func validNALs(_ data: Data) -> Bool {
        var r = ByteReader(data)
        guard r.remaining > 0 else { return false }
        while r.remaining > 0 {
            guard let n = try? r.u32(), n > 0, Int(n) <= r.remaining, (try? r.raw(Int(n))) != nil else { return false }
        }
        return true
    }

    func decode(_ frame: RemoteVideoFrame) throws {
        guard Int(frame.width) <= Self.maxDimension, Int(frame.height) <= Self.maxDimension, frame.width > 0, frame.height > 0 else {
            throw RemoteVideoError.tooLarge
        }
        guard Self.validNALs(frame.data) else { throw RemoteVideoError.badBitstream }
        if frame.keyframe && frame.parameterSets != sets { try configure(frame) }
        guard let session, let format, !(frame.keyframe && sets.isEmpty) else { throw RemoteVideoError.needsKeyframe }

        var block: CMBlockBuffer?
        let size = frame.data.count
        guard CMBlockBufferCreateWithMemoryBlock(allocator: nil, memoryBlock: nil, blockLength: size, blockAllocator: nil,
                                                 customBlockSource: nil, offsetToData: 0, dataLength: size, flags: 0,
                                                 blockBufferOut: &block) == noErr, let block else { throw RemoteVideoError.badBitstream }
        _ = frame.data.withUnsafeBytes { CMBlockBufferReplaceDataBytes(with: $0.baseAddress!, blockBuffer: block, offsetIntoDestination: 0, dataLength: size) }
        var sample: CMSampleBuffer?
        var sizes = [size]
        var timing = CMSampleTimingInfo(duration: .invalid, presentationTimeStamp: CMTime(value: CMTimeValue(frame.timestamp), timescale: 1_000_000),
                                        decodeTimeStamp: .invalid)
        guard CMSampleBufferCreateReady(allocator: nil, dataBuffer: block, formatDescription: format, sampleCount: 1,
                                        sampleTimingEntryCount: 1, sampleTimingArray: &timing, sampleSizeEntryCount: 1,
                                        sampleSizeArray: &sizes, sampleBufferOut: &sample) == noErr, let sample else {
            throw RemoteVideoError.badBitstream
        }
        let status = VTDecompressionSessionDecodeFrame(session, sampleBuffer: sample, flags: [], infoFlagsOut: nil) { [weak self] status, _, image, _, _ in
            guard status == noErr, let image else { return }
            self?.output(image)
        }
        guard status == noErr else { throw RemoteVideoError.decodeFailed(status) }
    }

    /// Waits for frames still being decoded.
    func flush() {
        if let session { VTDecompressionSessionWaitForAsynchronousFrames(session) }
    }

    private func configure(_ frame: RemoteVideoFrame) throws {
        reset()
        guard !frame.parameterSets.isEmpty, frame.parameterSets.count <= RemoteLimits.maxParameterSets,
              frame.parameterSets.allSatisfy({ !$0.isEmpty }) else { throw RemoteVideoError.badParameterSets }
        var desc: CMFormatDescription?
        let datas = frame.parameterSets.map { NSData(data: $0) }
        let pointers = datas.map { $0.bytes.assumingMemoryBound(to: UInt8.self) }
        let sizes = datas.map { $0.length }
        let status: OSStatus = frame.codec == .hevc
            ? CMVideoFormatDescriptionCreateFromHEVCParameterSets(allocator: nil, parameterSetCount: pointers.count, parameterSetPointers: pointers,
                                                                  parameterSetSizes: sizes, nalUnitHeaderLength: 4, extensions: nil, formatDescriptionOut: &desc)
            : CMVideoFormatDescriptionCreateFromH264ParameterSets(allocator: nil, parameterSetCount: pointers.count, parameterSetPointers: pointers,
                                                                  parameterSetSizes: sizes, nalUnitHeaderLength: 4, formatDescriptionOut: &desc)
        withExtendedLifetime(datas) {}
        guard status == noErr, let desc else { throw RemoteVideoError.badParameterSets }
        let dims = CMVideoFormatDescriptionGetDimensions(desc)
        guard dims.width > 0, dims.height > 0, Int(dims.width) <= Self.maxDimension, Int(dims.height) <= Self.maxDimension else {
            throw RemoteVideoError.tooLarge
        }
        let attrs: [CFString: Any] = [
            kCVPixelBufferPixelFormatTypeKey: kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange,
            kCVPixelBufferIOSurfacePropertiesKey: [:] as [CFString: Any],
        ]
        var s: VTDecompressionSession?
        let made = VTDecompressionSessionCreate(allocator: nil, formatDescription: desc, decoderSpecification: nil,
                                                imageBufferAttributes: attrs as CFDictionary, outputCallback: nil,
                                                decompressionSessionOut: &s)
        guard made == noErr, let s else { throw RemoteVideoError.decodeFailed(made) }
        VTSessionSetProperty(s, key: kVTDecompressionPropertyKey_RealTime, value: kCFBooleanTrue)
        session = s
        format = desc
        sets = frame.parameterSets
    }
}
