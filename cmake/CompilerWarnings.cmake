# Applies a consistent, strict warning set to a target.
function(apa_set_warnings target)
    if(MSVC)
        target_compile_options(${target} PRIVATE /W4 /permissive- /utf-8 /Zc:__cplusplus /EHsc
            /wd4100 # unreferenced formal parameter (common in interface implementations)
        )
        if(APA_WARNINGS_AS_ERRORS)
            target_compile_options(${target} PRIVATE /WX)
        endif()
        target_compile_definitions(${target} PRIVATE _CRT_SECURE_NO_WARNINGS NOMINMAX WIN32_LEAN_AND_MEAN)
    else()
        target_compile_options(${target} PRIVATE
            -Wall -Wextra -Wpedantic -Wshadow -Wnon-virtual-dtor -Wcast-align
            -Woverloaded-virtual -Wdouble-promotion -Wformat=2
            -Wimplicit-fallthrough
        )
        if(APA_WARNINGS_AS_ERRORS)
            target_compile_options(${target} PRIVATE -Werror)
        endif()
        if(WIN32)
            target_compile_definitions(${target} PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN)
        endif()
    endif()
endfunction()

# Hardening flags for release binaries.
function(apa_set_hardening target)
    if(NOT MSVC)
        target_compile_options(${target} PRIVATE -fstack-protector-strong)
        target_compile_definitions(${target} PRIVATE $<$<NOT:$<CONFIG:Debug>>:_FORTIFY_SOURCE=2>)
        if(APA_DEBUG_CONTAINERS)
            target_compile_definitions(${target} PRIVATE $<$<CONFIG:Debug>:_GLIBCXX_ASSERTIONS>)
        endif()
    else()
        target_compile_options(${target} PRIVATE /GS /guard:cf)
        target_link_options(${target} PRIVATE /guard:cf /DYNAMICBASE /NXCOMPAT)
    endif()
endfunction()

function(apa_set_static_runtime target)
    if(APA_STATIC_RUNTIME AND MINGW)
        target_link_options(${target} PRIVATE -static-libgcc -static-libstdc++ -Wl,-Bstatic,--whole-archive -lwinpthread -Wl,--no-whole-archive,-Bdynamic)
    endif()
endfunction()
