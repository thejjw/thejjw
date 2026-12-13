// One process per animation. The shell owns the temporary output until verification succeeds.
#include <avif/avif.h>
#include <webp/demux.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void require(int ok, const char *message)
{
    if (!ok) {
        fprintf(stderr, "AVIF: %s\n", message);
        exit(EXIT_FAILURE);
    }
}

static void check(avifResult result)
{
    require(result == AVIF_RESULT_OK, avifResultToString(result));
}

static void copy_metadata(const WebPDemuxer *demux, avifImage *image)
{
    WebPChunkIterator it;
    if (WebPDemuxGetChunk(demux, "ICCP", 1, &it)) {
        check(avifImageSetProfileICC(image, it.chunk.bytes, it.chunk.size));
        WebPDemuxReleaseChunkIterator(&it);
    }
    if (WebPDemuxGetChunk(demux, "EXIF", 1, &it)) {
        check(avifImageSetMetadataExif(image, it.chunk.bytes, it.chunk.size));
        WebPDemuxReleaseChunkIterator(&it);
    }
    if (WebPDemuxGetChunk(demux, "XMP ", 1, &it)) {
        check(avifImageSetMetadataXMP(image, it.chunk.bytes, it.chunk.size));
        WebPDemuxReleaseChunkIterator(&it);
    }
}

// WebP returns the fully composited canvas and the end timestamp in milliseconds.
static int next_frame(WebPAnimDecoder *source, uint8_t **pixels, int *previous)
{
    int end;
    require(WebPAnimDecoderGetNext(source, pixels, &end), "WebP decode failed");
    require(end > *previous, "cannot preserve nonpositive frame duration");
    int duration = end - *previous;
    *previous = end;
    return duration;
}

static void verify(WebPAnimDecoder *source, const WebPAnimInfo *info, const char *path,
                   int repeats, int lossless)
{
    avifDecoder *decoder = avifDecoderCreate();
    require(decoder != NULL, "decoder allocation failed");
    check(avifDecoderSetIOFile(decoder, path));
    check(avifDecoderParse(decoder));
    require(decoder->imageCount == (int)info->frame_count &&
            decoder->image->width == info->canvas_width &&
            decoder->image->height == info->canvas_height &&
            decoder->repetitionCount == repeats, "animation properties changed");

    WebPAnimDecoderReset(source);
    avifRGBImage rgb;
    avifRGBImageSetDefaults(&rgb, decoder->image);
    check(avifRGBImageAllocatePixels(&rgb));
    int previous = 0;
    for (int i = 0; i < decoder->imageCount; ++i) {
        uint8_t *pixels;
        int duration = next_frame(source, &pixels, &previous);
        check(avifDecoderNextImage(decoder));
        require(decoder->imageTiming.durationInTimescales * 1000 ==
                decoder->imageTiming.timescale * duration, "frame timing changed");
        check(avifImageYUVToRGB(decoder->image, &rgb));
        for (uint32_t y = 0; y < rgb.height; ++y) {
            const uint8_t *row = rgb.pixels + (size_t)y * rgb.rowBytes;
            const uint8_t *original = pixels + (size_t)y * rgb.width * 4;
            if (lossless) {
                require(!memcmp(row, original, rgb.width * 4), "lossless pixel mismatch");
            } else {
                for (uint32_t x = 3; x < rgb.width * 4; x += 4)
                    require(row[x] == original[x], "alpha mismatch");
            }
        }
    }
    avifRGBImageFreePixels(&rgb);
    avifDecoderDestroy(decoder);
}

// Encode a single WebP animation and verify the file read back from disk.
int main(int argc, char **argv)
{
    require(argc == 4, "expected input, output and quality");
    int quality = atoi(argv[3]);
    require(quality > 0 && quality <= 100, "invalid quality");
    FILE *input = fopen(argv[1], "rb");
    require(input && !fseek(input, 0, SEEK_END), "cannot open WebP");
    long size = ftell(input);
    require(size > 0 && !fseek(input, 0, SEEK_SET), "invalid WebP size");
    uint8_t *data = malloc(size);
    require(data && fread(data, 1, size, input) == (size_t)size, "cannot read WebP");
    fclose(input);
    WebPData webp = {data, size};
    WebPAnimDecoder *source = WebPAnimDecoderNew(&webp, NULL);
    WebPAnimInfo info;
    require(source && WebPAnimDecoderGetInfo(source, &info) && info.frame_count > 1,
            "expected animated WebP");

    avifEncoder *encoder = avifEncoderCreate();
    avifImage *image = avifImageCreate(info.canvas_width, info.canvas_height, 8, AVIF_PIXEL_FORMAT_YUV444);
    require(encoder && image, "encoder allocation failed");
    encoder->maxThreads = 4;
    encoder->speed = 6;
    encoder->timescale = 1000;
    // WebP counts total plays. AVIF counts repetitions after the first play.
    encoder->repetitionCount = info.loop_count ? (int)info.loop_count - 1 : AVIF_REPETITION_COUNT_INFINITE;
    encoder->quality = quality;
    encoder->qualityAlpha = AVIF_QUALITY_LOSSLESS;
    if (quality == AVIF_QUALITY_LOSSLESS)
        image->matrixCoefficients = AVIF_MATRIX_COEFFICIENTS_IDENTITY;
    copy_metadata(WebPAnimDecoderGetDemuxer(source), image);

    avifRGBImage rgb;
    avifRGBImageSetDefaults(&rgb, image);
    rgb.rowBytes = info.canvas_width * 4;
    int previous = 0;
    for (uint32_t i = 0; i < info.frame_count; ++i) {
        int duration = next_frame(source, &rgb.pixels, &previous);
        check(avifImageRGBToYUV(image, &rgb));
        check(avifEncoderAddImage(encoder, image, duration, AVIF_ADD_IMAGE_FLAG_NONE));
    }
    avifRWData encoded = AVIF_DATA_EMPTY;
    check(avifEncoderFinish(encoder, &encoded));
    int repeats = encoder->repetitionCount;
    avifEncoderDestroy(encoder);
    avifImageDestroy(image);
    FILE *output = fopen(argv[2], "wb");
    require(output && fwrite(encoded.data, 1, encoded.size, output) == encoded.size &&
            !fclose(output), "cannot write AVIF");
    avifRWDataFree(&encoded);
    verify(source, &info, argv[2], repeats, quality == AVIF_QUALITY_LOSSLESS);
    WebPAnimDecoderDelete(source);
    free(data);
    return 0;
}
