# CMakeList.txt : CMake project for Pe_analyzer, include source and define
# project specific logic here.
#

# Add source to this project's executable.
add_executable (Pe_analyzer "Pe_analyzer.cpp" "Pe_analyzer.h")

if (CMAKE_VERSION VERSION_GREATER 3.12)
  set_property(TARGET Pe_analyzer PROPERTY CXX_STANDARD 20)
endif()

# TODO: Add tests and install targets if needed.
