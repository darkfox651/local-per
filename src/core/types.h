#pragma once
#include <string>
#include <vector>
#include <string_view>
#include<array>
#include <cstdint>
enum class EntropyFinding : uint8_t {
    None = 0,
    PackedCode,
    EncryptedPayload,
    ImagePng,
    ImageJpg,
    CompressedZlib,
    NullPadding,
    Anomaly,
};


struct EntropyComparison {
    double entropy_all;     // Все байты
    double entropy_no_nop;
    double entropy_no_null;
    double entropy_no_int3;
    double entropy_no_all;  // Это без трех

    double nop_impact_pct;    // Насколько 0x90 занижает энтропию (%)
    double null_impact_pct;
    double int3_impact_pct;
    // вообще могут и другими занижать, но маловероятно что то кто то так заебется
};

struct sig_in_entropy {
    static constexpr std::array<uint8_t, 4> png = { 0x89, 0x50, 0x4E, 0x47 };
    static constexpr std::array<uint8_t, 3> jpeg = { 0xFF, 0xD8, 0xFF };
    static constexpr std::array<uint8_t, 2> bmp = { 0x42, 0x4D };
    static constexpr std::array<uint8_t, 4> gif = { 0x47, 0x49, 0x46, 0x38 };
    static constexpr std::array<uint8_t, 4> zip = { 0x50, 0x4B, 0x03, 0x04 };
    static constexpr std::array<uint8_t, 4> rar = { 0x52, 0x61, 0x72, 0x21 };
    static constexpr std::array<uint8_t, 2> zlib = { 0x78, 0x9C };
    static constexpr std::array<uint8_t, 2> zlib_best = { 0x78, 0xDA };
    static constexpr std::array<uint8_t, 2> gzip = { 0x1F, 0x8B };
    static constexpr std::array<uint8_t, 6> seven_zip = { 0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C };
    static constexpr std::array<uint8_t, 2> exe = { 0x4D, 0x5A };//все сигнатуры по 2 байта мутные потому что могут встретиться в коде и просто так
    static constexpr std::array<uint8_t, 4> elf = { 0x7F, 0x45, 0x4C, 0x46 };
    static constexpr std::array<uint8_t, 4> pdf = { 0x25, 0x50, 0x44, 0x46 };
};

struct MatchResult {
    // Используем наш enum, который создавали ранее
    EntropyFinding type = EntropyFinding::None;
    size_t offset = 0;
    bool found = false;
};
struct SignatureInfo {
    bool has_signature = false; // Есть ли вообще подпись
    bool is_valid = false;      // Прошла ли она проверку целостности
    std::vector<std::string> issuer;         // Кто выдал сертификат (например, Microsoft)
    std::vector<std::string> subject;        // На кого выдан (владелец)
};

struct SectionEntropyData {
    std::string section_name;
    EntropyComparison comparison;
    std::vector<MatchResult> found_signatures;
};

struct RawFileData {
    std::string file_name;
    std::string header;
    uint64_t entry_point = 0;
    std::vector<std::string> imported_functions;
    std::vector<std::string> imported_dlls;
    std::vector<std::string> section_names;
    std::vector<std::uint64_t> section_size;
    std::vector<std::uint64_t> section_raw_size;
    std::vector<std::uint64_t> section_virtual_size;
    std::vector<std::uint32_t> section_character;
    std::vector<std::uint64_t> section_virtual_add;
    std::vector<std::uint32_t> section_offset;
    std::vector<std::uint32_t> section_alignment;
    std::vector<SectionEntropyData> sections_entropy;
    std::vector<uint8_t> text_section_bytes;
    SignatureInfo sig_info;
    
    struct tls_info {
        std::vector<uint64_t>addr;
        std::vector<std::string>cool_addr;
        size_t fill_zero;
    };
    tls_info tls_info;
    std::vector<std::string> raw_strings;
    int section_count;
    bool is_pe = true;
};

struct cap_disass {
    std::vector<std::string_view> asm_alert;
    int asm_risk;
    int all_ret;
    int direct_syscall = 0;
    int  rop_count = 0;
    bool anti_debug = false;
    bool rop_find = false;
    bool ollwm_obs = false;
};


struct AnalysisResult {
    cap_disass ASM_SCAN;
    struct sec_info 
    {
        std::vector<std::string> sec_name;
        std::vector<uint8_t>info_code;
        std::vector<short int> packed;
    };
    sec_info section_packed_info;
    std::vector<std::string> alerts;
    std::vector<std::string> chains;
    double text_entropy = 0.0;
    int risk_score = 0;
    bool text_packed = false;
};