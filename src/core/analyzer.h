#pragma once
#include "types.h"

namespace analyzer {
    AnalysisResult analyze(const RawFileData& raw_data);
    double calculate_entropy(const std::vector<uint8_t>& bytes);
}