# Boardcast for classic Mac OS (System 7, 68k), built with Retro68:
#
#   cmake -S packaging/macintosh -B build/mac \
#     -DCMAKE_TOOLCHAIN_FILE=<Retro68-build>/toolchain/m68k-apple-macos/cmake/retro68.toolchain.cmake
#   cmake --build build/mac
#
# or simply `make mac RETRO68=<Retro68-build>` from the repository root.
# Three parts, each as .bin (MacBinary) and .dsk, and all of them together on
# Boardcast-System7.dsk (an 800K disk image):
#   Boardcast             the app with a window (hides into the background)
#   Boardcast Background  the same leaf as a background-only app
#   Boardcast Strip       the Control Strip module (System 7.5 and later)
cmake_minimum_required(VERSION 3.10)
project(BoardcastMac C)

list(APPEND REZ_INCLUDE_PATH ${CMAKE_CURRENT_SOURCE_DIR})
set(CORE mac_core.c mac_net.c mac_image.c bc_leaf.c bc_text.c bc_png.c bc_inflate.c bc_deflate.c bc_scale.c)
set(OPTS "-ffunction-sections;-Wall;-Wno-pointer-sign;-Wno-multichar;-Os")

add_application(Boardcast mac_app.c ${CORE} boardcast.r CREATOR BcSt)
set_target_properties(Boardcast PROPERTIES COMPILE_OPTIONS "${OPTS}" LINK_FLAGS "-Wl,-gc-sections")

add_application(BoardcastBackground mac_bg.c ${CORE} boardcast_bg.r CREATOR BcSb)
set_target_properties(BoardcastBackground PROPERTIES COMPILE_OPTIONS "${OPTS}" LINK_FLAGS "-Wl,-gc-sections")

# The Control Strip module: a flat code resource, wrapped into an 'sdev' file
add_executable(BoardcastStrip bc_strip.c)
set_target_properties(BoardcastStrip PROPERTIES
    COMPILE_OPTIONS "${OPTS}"
    LINK_FLAGS "-Wl,--mac-flat -Wl,-eBOARDCASTSTRIP -Wl,-gc-sections")
add_custom_command(
    OUTPUT BoardcastStrip.bin BoardcastStrip.dsk
    COMMAND ${REZ} ${CMAKE_CURRENT_SOURCE_DIR}/boardcast_strip.r -I${CMAKE_CURRENT_SOURCE_DIR}
            -I${REZ_TEMPLATES_PATH} -o BoardcastStrip.bin --cc BoardcastStrip.dsk -t sdev -c BcSc
    DEPENDS BoardcastStrip boardcast_strip.r boardcast_icons.r)
add_custom_target(BoardcastStripFile ALL DEPENDS BoardcastStrip.bin)

# All three on one disk, under the names a Mac user sees, with the Finder's
# "has bundle" flag set so their icons show
get_filename_component(HFS_BIN ${REZ} DIRECTORY)
add_custom_command(
    OUTPUT Boardcast-System7.dsk
    COMMAND ${CMAKE_COMMAND} -E remove -f Boardcast-System7.dsk
    COMMAND dd if=/dev/zero of=Boardcast-System7.dsk bs=1024 count=800 2>/dev/null
    COMMAND python3 ${CMAKE_CURRENT_SOURCE_DIR}/icon/set_bundle.py Boardcast.bin
            BoardcastBackground.bin BoardcastStrip.bin
    COMMAND ${HFS_BIN}/hformat -l Boardcast Boardcast-System7.dsk >/dev/null
    COMMAND ${HFS_BIN}/hcopy -m Boardcast.bin ":Boardcast"
    COMMAND ${HFS_BIN}/hcopy -m BoardcastBackground.bin ":Boardcast Background"
    COMMAND ${HFS_BIN}/hcopy -m BoardcastStrip.bin ":Boardcast Strip"
    COMMAND ${HFS_BIN}/humount
    DEPENDS Boardcast BoardcastBackground BoardcastStrip.bin)
add_custom_target(BoardcastDisk ALL DEPENDS Boardcast-System7.dsk)

# Test builds for an emulator: they join a fixed hub, and the window app
# copies a text by itself (BC_SELFTEST in mac_core.c).
#   cmake -DBOARDCAST_SELFTEST=127.0.0.1:33999
set(BOARDCAST_SELFTEST "" CACHE STRING "hub IP:port for the self-test builds")
if(BOARDCAST_SELFTEST)
    add_application(BoardcastSelfTest mac_app.c ${CORE} boardcast.r CREATOR BcSt)
    add_application(BoardcastBackgroundSelfTest mac_bg.c ${CORE} boardcast_bg.r CREATOR BcSb)
    # the same, acting like a Mac without Color QuickDraw (black and white pictures)
    add_application(BoardcastSelfTestBW mac_app.c ${CORE} boardcast.r CREATOR BcSt)
    target_compile_definitions(BoardcastSelfTestBW PRIVATE BC_SELFTEST_BW)
    foreach(t BoardcastSelfTest BoardcastBackgroundSelfTest BoardcastSelfTestBW)
        target_compile_definitions(${t} PRIVATE BC_SELFTEST BC_SELFTEST_HUB="${BOARDCAST_SELFTEST}")
        set_target_properties(${t} PROPERTIES COMPILE_OPTIONS "${OPTS}" LINK_FLAGS "-Wl,-gc-sections")
    endforeach()
endif()
