cmake_minimum_required(VERSION 3.15)
project(Pe_analyzer CXX)
set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(capstone_DIR "C:/Users/Name/Desktop/capstone-6.0.0-Alpha11/out/install/windows-x64/lib/cmake/capstone")
include_directories(src)
include_directories("C:/Users/Name/Desktop/capstone-6.0.0-Alpha11/out/install/windows-x64/include")
# 1. Указываем путь к папке include, чтобы студия видела #include <LIEF/LIEF.hpp>
# (Используй ПРЯМЫЕ слэши / в путях CMake, даже на Windows!)
include_directories("C:/Users/Name/Desktop/LIEF-1.0.0-win64/include")
link_directories("C:/Users/Name/Desktop/capstone-6.0.0-Alpha11/out/install/windows-x64/lib")
# 2. Указываем путь к самой библиотеке LIEF.lib (она лежит в папке lib внутри скачанного архива)
link_directories("C:/Users/Name/Desktop/LIEF-1.0.0-win64/lib")# вот эти пути поменять, все которые есть
find_package(capstone REQUIRED)
include_directories(src src/core)
add_compile_definitions(NOMINMAX)
add_executable(Pe_analyzer WIN32
    src/ui/main.cpp
    src/core/analyzer.cpp
    src/core/analyzer.h
    src/core/parser.cpp
    src/core/parser.h
    src/core/types.h
    src/core/disass.h
    src/core/disass.cpp
    src/core/save.cpp
    src/core/save.h
    src/ui/ui_theme.h
    src/ui/ui_views.h
    src/ui/ui_views.cpp
)
set(IMGUI_DIR "${CMAKE_CURRENT_SOURCE_DIR}/third_party/imgui")

# Собираем статическую библиотеку ImGui из локальных исходников
add_library(imgui_dx11 STATIC
    ${IMGUI_DIR}/imgui.cpp
    ${IMGUI_DIR}/imgui_draw.cpp
    ${IMGUI_DIR}/imgui_tables.cpp
    ${IMGUI_DIR}/imgui_widgets.cpp
    ${IMGUI_DIR}/imgui_impl_win32.cpp
    ${IMGUI_DIR}/imgui_impl_dx11.cpp
)

target_include_directories(imgui_dx11 PUBLIC ${IMGUI_DIR})
set_target_properties(Pe_analyzer PROPERTIES 
    LINK_FLAGS "/NODEFAULTLIB:MSVCRT"
)
# 3. Линкуем файл библиотеки к нашему exe. 
# Обычно он называется LIEF.lib (проверь точное имя в папке LIEF-1.0.0-win64/lib)
target_link_libraries(Pe_analyzer PRIVATE LIEF Advapi32 BCrypt capstone libucrt.lib)
target_link_libraries(Pe_analyzer PRIVATE 
    LIEF 
    Advapi32 
    BCrypt 
    capstone 
    libucrt.lib
    imgui_dx11
    d3d11
    comdlg32
)
