# sim8086

An Intel 8086 emulator in C. It decodes 16 bit machine code, prints it back as assembly, runs it and can estimate the clocks.

![A 64 by 64 picture with a green frame, drawn by an 8086 program](assets/rectangle.png)

This picture comes from a 68 byte program, `samples/listing_0055_challenge_rectangle`. The program writes the pixels into memory and the emulator dumps the memory to a file. The samples are listings from Casey Muratori's [Performance-Aware Programming](https://www.computerenhance.com/) course.

## Run

```sh
make
./sim8086 samples/listing_0052_memory_add_loop --show-runtime-asm --show-clocks
```

| Option | What it does |
| --- | --- |
| `--show-runtime-asm` | prints each instruction as it runs |
| `--show-clocks` | prints the estimated clocks |
| `--mem-dump <file>` | writes the whole memory to a file, or to stdout with no file name |

`make debug` builds it with debug logs.

## Make the picture

```sh
./sim8086 samples/listing_0055_challenge_rectangle --mem-dump dump.data
tail -c +257 dump.data | head -c 16384 > pixels.data
ffmpeg -f rawvideo -pixel_format rgba -video_size 64x64 -i pixels.data -vf scale=768:768:flags=neighbor out.png
```

## Limits

It was made for fun and to learn. It covers the common instructions and some are still missing. Listings 38 to 41 are exercises for the decoder: they stop with an assert when they reach something that is missing. The reference is the [8086 family user's manual](https://edge.edx.org/c4x/BITSPilani/EEE231/asset/8086_family_Users_Manual_1_.pdf).
