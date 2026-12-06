#include "parser.h"
#include<LIEF/PE.hpp>
#include<LIEF/PE/Header.hpp>
#include<LIEF/PE/Section.h>
#include<LIEF/PE/Parser.hpp>
#include<LIEF/Abstract/Binary.hpp>
#include<array>
#include<vector>
#include <algorithm>
#include"analyzer.h"
#include"types.h"
#include<LIEF/PE/signature/Signature.hpp>
#include <LIEF/PE/signature/ContentInfo.hpp>
void check_siguat(const LIEF::PE::Binary& binary, SignatureInfo& sig_check) {
    if (!binary.has_signatures()) {
        sig_check.has_signature = false;
        sig_check.is_valid = false;
        return;
    }
    sig_check.has_signature = true;
    bool all_signatures_valid = true;
    for (const LIEF::PE::Signature& sig : binary.signatures()) {
        LIEF::PE::Signature::VERIFICATION_FLAGS flags = sig.check();
        if (flags != LIEF::PE::Signature::VERIFICATION_FLAGS::OK) {
            all_signatures_valid = false;
        }
        if (!sig.signers().empty()) {
            auto it = sig.signers().begin();
            const auto& signer = *it;
            if (signer.cert()) {
                sig_check.subject.push_back(signer.cert()->subject());
                sig_check.issuer.push_back(signer.cert()->issuer());
            }
        }
    }
    sig_check.is_valid = all_signatures_valid;
}

struct SigEntry {
    const uint8_t* data;
    uint8_t len;
    EntropyFinding type;
};
MatchResult find_sig(LIEF::span<const uint8_t> bytes) {
    MatchResult result;
    static constexpr SigEntry sigs[] = {
            { sig_in_entropy::png.data(),       4, EntropyFinding::ImagePng },
            { sig_in_entropy::jpeg.data(),      3, EntropyFinding::ImageJpg },
            { sig_in_entropy::bmp.data(),       2, EntropyFinding::Anomaly },
            { sig_in_entropy::gif.data(),       4, EntropyFinding::Anomaly },
            { sig_in_entropy::zip.data(),       4, EntropyFinding::CompressedZlib },
            { sig_in_entropy::rar.data(),       4, EntropyFinding::CompressedZlib },
            { sig_in_entropy::zlib.data(),      2, EntropyFinding::CompressedZlib },
            { sig_in_entropy::zlib_best.data(), 2, EntropyFinding::CompressedZlib },
            { sig_in_entropy::gzip.data(),      2, EntropyFinding::CompressedZlib },
            { sig_in_entropy::seven_zip.data(), 6, EntropyFinding::CompressedZlib },
            { sig_in_entropy::exe.data(),       2, EntropyFinding::Anomaly },
            { sig_in_entropy::elf.data(),       4, EntropyFinding::Anomaly },
            { sig_in_entropy::pdf.data(),       4, EntropyFinding::Anomaly },
    };
    static constexpr auto first_byte_lut = []() {
        std::array<uint8_t, 256> lut{};
        lut.fill(0xFF);
        for (int i = 12; i >= 0; --i) {
            lut[sigs[i].data[0]] = static_cast<uint8_t>(i);
        }
        return lut;
    }();

    const uint8_t* ptr = bytes.data();
    const size_t total_size = bytes.size();

    for (size_t i = 0; i < total_size; ++i) {
        uint8_t idx = first_byte_lut[ptr[i]];

        if (idx == 0xFF) [[likely]] {
            continue;
        }

        for (size_t s = idx; s < 13 && sigs[s].data[0] == ptr[i]; ++s) {
            const auto& entry = sigs[s];
            if (total_size - i >= entry.len &&
                std::memcmp(ptr + i + 1, entry.data + 1, entry.len - 1) == 0) {
                MatchResult result;
                result.type = entry.type;
                result.offset = i;
                result.found = true;
                return result;
            }
        }
    }

    return MatchResult{};
}

double calculate_entropy_excluding(LIEF::span<const uint8_t> bytes, const std::vector<uint8_t>& exclude) {
    if (bytes.empty()) {
        return 0.0;
    }
    int64_t count = 0;
    std::array<uint64_t, 256> freq = { 0 };
    for (size_t i = 0; i < bytes.size(); ++i) {
        // ИСПРАВЛЕНИЕ: Ищем конкретный байт x внутри черного списка exclude
        if (std::find(exclude.begin(), exclude.end(), bytes[i]) != exclude.end()) {
            continue; // Пропускаем исключенные байты (0x00, 0x90, 0xCC)
        }
        freq[bytes[i]]++;
        count++;
    }
    if (count == 0) {
        return 0.0;
    }
    double entropy = 0.0;
    for (size_t i = 0; i < freq.size(); ++i) {
        // ИСПРАВЛЕНИЕ: Считаем логарифм ТОЛЬКО для тех байт, которые реально есть в секции (x > 0)
        if (freq[i] > 0) {
            double prob = static_cast<double>(freq[i]) / static_cast<double>(count);
            entropy -= prob * std::log2(prob);
        }
    }

    return entropy;
}
EntropyComparison analyz_entropy_impact(LIEF::span<const uint8_t>& bytes) {
    EntropyComparison result;
        result.entropy_all = calculate_entropy_excluding(bytes, {});
        result.entropy_no_nop = calculate_entropy_excluding(bytes, { 0x90 });
        result.entropy_no_null = calculate_entropy_excluding(bytes, { 0x00 });
        result.entropy_no_int3 = calculate_entropy_excluding(bytes, { 0xCC });
        result.entropy_no_all = calculate_entropy_excluding(bytes, { 0x00, 0x90, 0xCC });

        // Считаем процент влияния каждого байта
        // Формула: (entropy_without - entropy_all) / entropy_all * 100
        // Если результат положительный - байт занижает энтропию
        if (result.entropy_all > 0) {
            result.nop_impact_pct = ((result.entropy_no_nop - result.entropy_all) / result.entropy_all) * 100.0;
            result.null_impact_pct = ((result.entropy_no_null - result.entropy_all) / result.entropy_all) * 100.0;
            result.int3_impact_pct = ((result.entropy_no_int3 - result.entropy_all) / result.entropy_all) * 100.0;
        }
        else {
            result.nop_impact_pct = 0;
            result.null_impact_pct = 0;
            result.int3_impact_pct = 0;
        }
     
    return result;
}

namespace parser {
    RawFileData parse_binary(const std::string& file_path) {
        RawFileData data;
        SectionEntropyData sed;
        data.file_name = file_path;
        auto binary = LIEF::PE::Parser::parse(data.file_name);
        if (!binary) {
            data.is_pe = false;
            return data; // Не падаем, если файл не PE или не открылся
        }
        data.imported_dlls = binary->imported_libraries();
        int count = 0;
        if (binary->has_tls()) {
            const LIEF::PE::TLS& tls =*(binary->tls());
            data.tls_info.addr = tls.callbacks();
            data.tls_info.fill_zero = tls.sizeof_zero_fill();
            if (data.tls_info.addr.size() != 0) {
                for (int i = 0;i < data.tls_info.addr.size();++i) {
                    data.tls_info.cool_addr.push_back(std::format("0x{:X}", data.tls_info.addr[i]));
                }
            }
        }
        for (const LIEF::Function& func : binary->imported_functions()) {
            data.imported_functions.push_back(func.name());
        }
        for (const auto& sec : binary->sections()) {
            count++;
            data.section_names.push_back(sec.name());
            data.section_size.push_back(sec.size());
            data.section_character.push_back(sec.characteristics());
            data.section_raw_size.push_back(sec.sizeof_raw_data());
            data.section_virtual_size.push_back(sec.virtual_size());
            data.section_virtual_add.push_back(sec.virtual_address());
            data.section_offset.push_back(sec.pointerto_raw_data());
            data.section_alignment.push_back(sec.pointerto_relocation());
            
            if (sec.name() == ".text") {
                auto content = binary->get_content_from_virtual_address(sec.virtual_address(), sec.virtual_size());
                data.text_section_bytes.assign(content.begin(), content.end());
            }
            // Собираем данные по энтропии для секции
            sed.section_name = sec.name();
            auto content = sec.content();
            sed.comparison = analyz_entropy_impact(content);
            if (sec.name() == ".rdata") {
                std::string cur;
                for (uint8_t byte : content) {
                    if (std::isprint(byte)) {
                        cur.push_back(static_cast<char>(byte));
                    }
                    else {
                        if(cur.size()>=4){
							data.raw_strings.push_back(std::move(cur));
                        }
                            cur.clear();
                    }
                }
				if (cur.size() >= 4) {
					data.raw_strings.push_back(std::move(cur));
                    cur.clear();
                }
            }
            // Ищем сигнатуры отдельно (если нужно по всей секции)
            content = sec.content();
            MatchResult sig = find_sig(content);
            if (sig.found) {
                sed.found_signatures.push_back(sig);
            }

            data.sections_entropy.push_back(sed);
        }   
        check_siguat(*binary,data.sig_info);
        data.section_count = count;
        return data;
    }
} // namespace parser