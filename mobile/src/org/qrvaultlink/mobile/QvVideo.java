package org.qrvaultlink.mobile;

import android.media.Image;
import android.media.MediaCodec;
import android.media.MediaCodecInfo;
import android.media.MediaFormat;
import android.media.MediaMuxer;
import com.google.zxing.common.BitMatrix;
import java.io.File;
import java.nio.ByteBuffer;

/**
 * Writes an animated QR as an MP4 video (H.264), one QR frame per video frame at 5 frames per second:
 * the same kind of file as QRVaultLink desktop, readable there with Decode QR → Add a video.
 * Frames are drawn straight into the encoder's luma plane (black and white), no files in between.
 */
final class QvVideo {
    private QvVideo() { }

    interface Progress { void at(int done, int total); }

    static final int SIDE = 640;          // multiple of 16, a size every H.264 encoder accepts

    static void write(QvCodec.FountainEncoder enc, int frames, File out, Progress progress) throws Exception {
        MediaFormat fmt = MediaFormat.createVideoFormat(MediaFormat.MIMETYPE_VIDEO_AVC, SIDE, SIDE);
        fmt.setInteger(MediaFormat.KEY_COLOR_FORMAT, MediaCodecInfo.CodecCapabilities.COLOR_FormatYUV420Flexible);
        fmt.setInteger(MediaFormat.KEY_BIT_RATE, 2_500_000);
        fmt.setInteger(MediaFormat.KEY_FRAME_RATE, QvCodec.VIDEO_FPS);
        fmt.setInteger(MediaFormat.KEY_I_FRAME_INTERVAL, 1);
        MediaCodec codec = MediaCodec.createEncoderByType(MediaFormat.MIMETYPE_VIDEO_AVC);
        MediaMuxer muxer = null;
        boolean muxerStarted = false;
        try {
            codec.configure(fmt, null, null, MediaCodec.CONFIGURE_FLAG_ENCODE);
            codec.start();
            muxer = new MediaMuxer(out.getAbsolutePath(), MediaMuxer.OutputFormat.MUXER_OUTPUT_MPEG_4);
            MediaCodec.BufferInfo info = new MediaCodec.BufferInfo();
            int[] track = {-1};
            byte[] luma = new byte[SIDE * SIDE];
            for (int f = 0; f <= frames; f++) {
                int in;
                while ((in = codec.dequeueInputBuffer(10_000)) < 0) {
                    muxerStarted = drain(codec, muxer, info, track, muxerStarted, false);
                }
                long pts = f * 1_000_000L / QvCodec.VIDEO_FPS;
                if (f == frames) {
                    codec.queueInputBuffer(in, 0, 0, pts, MediaCodec.BUFFER_FLAG_END_OF_STREAM);
                    break;
                }
                draw(Qr.matrix(enc.frame(f)), luma);
                Image img = codec.getInputImage(in);
                if (img == null) throw new IllegalStateException("The video encoder does not accept frames.");
                fill(img, luma);
                codec.queueInputBuffer(in, 0, SIDE * SIDE * 3 / 2, pts, 0);
                muxerStarted = drain(codec, muxer, info, track, muxerStarted, false);
                if (progress != null) progress.at(f + 1, frames);
            }
            muxerStarted = drain(codec, muxer, info, track, muxerStarted, true);
        } finally {
            try { codec.stop(); } catch (Exception ignored) { }
            codec.release();
            if (muxer != null) {
                try { if (muxerStarted) muxer.stop(); } catch (Exception ignored) { }
                muxer.release();
            }
        }
    }

    /** The QR centred on white, whole pixels per module. */
    private static void draw(BitMatrix m, byte[] luma) {
        java.util.Arrays.fill(luma, (byte) 0xEB);                  // video white (235)
        int n = m.getWidth();
        int scale = Math.max(1, SIDE / n);
        int off = (SIDE - n * scale) / 2;
        for (int y = 0; y < n; y++) {
            for (int x = 0; x < n; x++) {
                if (!m.get(x, y)) continue;
                for (int dy = 0; dy < scale; dy++) {
                    int row = (off + y * scale + dy) * SIDE + off + x * scale;
                    java.util.Arrays.fill(luma, row, row + scale, (byte) 0x10);   // video black (16)
                }
            }
        }
    }

    private static void fill(Image img, byte[] luma) {
        Image.Plane[] p = img.getPlanes();
        ByteBuffer y = p[0].getBuffer();
        int rs = p[0].getRowStride(), ps = p[0].getPixelStride();
        for (int r = 0; r < SIDE; r++) {
            if (ps == 1) {
                y.position(r * rs);
                y.put(luma, r * SIDE, SIDE);
            } else {
                for (int c = 0; c < SIDE; c++) y.put(r * rs + c * ps, luma[r * SIDE + c]);
            }
        }
        for (int k = 1; k < 3; k++) {                               // no colour: chroma 128
            ByteBuffer b = p[k].getBuffer();
            int crs = p[k].getRowStride(), cps = p[k].getPixelStride();
            for (int r = 0; r < SIDE / 2; r++) {
                for (int c = 0; c < SIDE / 2; c++) {
                    int pos = r * crs + c * cps;
                    if (pos < b.capacity()) b.put(pos, (byte) 128);
                }
            }
        }
    }

    private static boolean drain(MediaCodec codec, MediaMuxer muxer, MediaCodec.BufferInfo info, int[] track,
                                 boolean started, boolean untilEnd) {
        while (true) {
            int out = codec.dequeueOutputBuffer(info, untilEnd ? 10_000 : 0);
            if (out == MediaCodec.INFO_TRY_AGAIN_LATER) {
                if (!untilEnd) return started;
                continue;
            }
            if (out == MediaCodec.INFO_OUTPUT_FORMAT_CHANGED) {
                track[0] = muxer.addTrack(codec.getOutputFormat());
                muxer.start();
                started = true;
                continue;
            }
            if (out < 0) continue;
            ByteBuffer data = codec.getOutputBuffer(out);
            if ((info.flags & MediaCodec.BUFFER_FLAG_CODEC_CONFIG) != 0) info.size = 0;
            if (info.size > 0 && started && data != null) {
                data.position(info.offset);
                data.limit(info.offset + info.size);
                muxer.writeSampleData(track[0], data, info);
            }
            codec.releaseOutputBuffer(out, false);
            if ((info.flags & MediaCodec.BUFFER_FLAG_END_OF_STREAM) != 0) return started;
        }
    }
}
