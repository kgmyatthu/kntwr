# Root integration: add_subdirectory(src/qualification), then link
# kntwr_veh_census into the runtime. No launcher/runtime-header changes here.
# OFF builds contain only inert functions, with no VEH/Windows/CRT machinery.
option(KNTWR_QUALIFICATION "Enable the non-shipping PAGE_GUARD field census" OFF)
add_library(kntwr_veh_census STATIC kntwr_veh_census.cpp)
kntwr_host_flags(kntwr_veh_census 17 none)
target_include_directories(kntwr_veh_census PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
if(KNTWR_QUALIFICATION)
  target_compile_definitions(kntwr_veh_census PRIVATE KNTWR_QUALIFICATION=1)
endif()
