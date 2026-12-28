#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "instruction.h"
#include "processor.h"
#include "decoder.h"

int main(int argc, char *argv[]) {
    if (argc < 2)  {
        fprintf(stderr, "[NO_ARG_ERR]: no file arg provided\n");
        return EXIT_FAILURE;
    }

    u8 should_dump_mem = 0;
    char* mem_dump_filepath = "";

    processor_t cpu = { 0 };
    decoder_context_t decoder_ctx;

    const char* filepath = argv[1];
    FILE *file = fopen(filepath, "r");
    if (file == NULL)
        goto bad_path_error;

    u8 show_runtime_asm = FALSE;
    u8 show_clocks = FALSE;

    // Parse command line arguments
    for (int i=2; i<argc; i++) {
        if (!strcmp(argv[i], "--show-runtime-asm")) {
            show_runtime_asm = TRUE;
            continue;
        }
        if (!strcmp(argv[i], "--show-clocks")) {
            show_clocks = TRUE;
            continue;
        }
        if (!strcmp(argv[i], "--mem-dump")) {
            if (argc > i+1 && argv[i+1][0] != '-' && argv[i+1][1] != '-') {
                mem_dump_filepath = argv[i+1];
                i++;
            }
            should_dump_mem = 1;
            continue;
        }
    }

    fseek(file, 0, SEEK_END);
    u32 file_size = ftell(file);
    rewind(file);

    u8 *program = malloc(file_size * sizeof(u8));

    u32 bytes_read = 0;
    for (u32 nread=0;
        (nread = fread(program, sizeof(u8), file_size, file)) > 0;
        ) {
        bytes_read += nread;
    }
    if (ferror(file))
        goto read_error;

    fclose(file);

    if (!processor_init(&cpu, program, bytes_read))
        goto processor_error;

    u32 clocks_taken = 0;
    while (1) {
        u32 old_ip = cpu.ip;
        instruction_t instruction = { 0 };

        char line[32] = {0};
        if (!processor_fetch_instruction(&cpu, &instruction, (char *)line)) {
            break;
        }

        if (show_runtime_asm) {
            printf("%s", line);
        }
        if (show_clocks) {
            const u32 clocks = processor_clocks_for(instruction);
            clocks_taken += clocks;
            printf(" ; clocks: +%d | total: %d", clocks, clocks_taken);
        }
        if (show_runtime_asm || show_clocks) {
            printf("\n");
        }

        u32 exec_err = processor_exec(&cpu, instruction);
        if (exec_err) {
            fprintf(stderr, "Failed execution of instruction at PC: %d\n", decoder_ctx.pc);
            break;
        }
    }

    processor_state_dump(&cpu, stdout);
    if (show_clocks) {
        printf("Total clocks taken (estimate): %d\n", clocks_taken);
    }
    if (should_dump_mem) {
        printf("Dumping mem to %s\n",
                strlen(mem_dump_filepath) != 0 ? mem_dump_filepath : "stdout");
        FILE *file = strlen(mem_dump_filepath) != 0 ? fopen(mem_dump_filepath, "wb+") : stdout;
        if (file == NULL)
            goto mem_bad_path_error;
        processor_mem_dump(&cpu, file);
    }

    return EXIT_SUCCESS;

processor_error: 
    fprintf(stderr, "[PROCESSOR_ERR]: Couldn't initialize processor data\n");
    return EXIT_FAILURE;
bad_path_error: 
    fprintf(stderr, "[BAD_PATH_ERR]: path %s might not exist\n", filepath);
    return EXIT_FAILURE;
mem_bad_path_error: 
    fprintf(stderr, "[BAD_PATH_ERR]: path %s might not exist\n", mem_dump_filepath);
    return EXIT_FAILURE;
read_error:
    fprintf(stderr, "[READ_FILE_ERR]: error reading file!\n");
    fclose(file);
    return EXIT_FAILURE;
}
