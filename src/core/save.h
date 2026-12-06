#pragma once
#include"types.h"
namespace save_result {
	bool save_report_to_file(const std::string& output_path, const RawFileData& raw_data, const AnalysisResult& result);
}