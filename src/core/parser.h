#pragma once
#include "types.h"
#include <string>
typedef struct {
    const char* name;
    double      expected_min_entropy;
    double      expected_max_entropy;
    uint8_t     is_code;              // 1 если секция с кодом
} SectionProfile;

static const SectionProfile SECTION_PROFILES[] = {
    { ".text",  5.0, 6.8, 1 },
    { ".rdata", 4.5, 6.5, 0 },
    { ".data",  2.0, 5.5, 0 },
    { ".rsrc",  3.0, 7.9, 0 },  // Широкий диапазон из-за картинок
    { ".reloc", 3.5, 5.5, 0 },
    { ".pdata", 4.0, 5.5, 0 },
    { ".bss",   0.0, 0.0, 0 },  // На диске нулевая
    { NULL, 0, 0, 0 }           // Терминатор
};

namespace parser {
    RawFileData parse_binary(const std::string& file_path);
}