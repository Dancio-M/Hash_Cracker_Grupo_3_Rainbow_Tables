function(check expected output)
    execute_process(COMMAND "${CLI}" ${ARGN}
        RESULT_VARIABLE status OUTPUT_VARIABLE stdout ERROR_VARIABLE stderr)
    if(NOT status STREQUAL expected OR NOT stdout MATCHES "${output}")
        message(FATAL_ERROR
            "Args [${ARGN}]: expected ${expected} and [${output}]; got ${status}\n${stdout}${stderr}")
    endif()
endfunction()

file(MAKE_DIRECTORY "${WORK_DIR}")
set(demo_words "${SOURCE_DIR}/wordlists/10k-most-common.txt")
set(small_words "${SOURCE_DIR}/tests/data/small_wordlist.txt")
set(password 5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8)
set(sha3_256 c0067d4af4e87f00dbac63b6156828237059172d1bbeac67427345d6a9fda484)
set(sha3_512 e9a75486736a550af4fea861e2378305c4a555a05094dee1dca2f68afea49cc3a50e8de6ea131ea521311f4d6fb054a146e8282f8e35ff2e6368c1a62e909716)
set(a2 2c3a4249d77070058649dbd822dcaf7957586fce428cfb2ca88b94741eda8b07)
set(password1 19513fdc9da4fb72a4a05eb66917548d3c90ff94d5419e1f2363eea89dfee1dd)
set(missing 3cbdbe4ce19f8a30126472416497822f79d1e3c4885ba6aad6e90ad2eaf45c2b)

check(0 "^password\n$" --hash "${password}" --wordlist "${demo_words}" --threads 4)
check(0 "^a2\n$" --hash "${a2}" --bruteforce --max-length 2 --threads 3)
check(0 "^Password1\n$" --hash "${password1}" --wordlist "${small_words}"
    --rules --chain-rules --threads 3)
check(0 "^password\n$" --hash "${sha3_256}" --type sha3-256 --wordlist "${small_words}")
check(0 "^password\n$" --hash "${sha3_512}" --type sha3-512 --wordlist "${small_words}")

set(targets "${WORK_DIR}/targets.txt")
string(TOUPPER "${password}" uppercase)
file(WRITE "${targets}" "${password}\n${missing}\r\nbad\n${uppercase}")
check(1 "^Line 1: FOUND ${password} password\nLine 2: NOT FOUND ${missing}\nLine 3: INVALID HASH\nLine 4: FOUND ${password} password\n$"
    --batch "${targets}" --type sha256 --wordlist "${small_words}")
file(WRITE "${targets}" "${sha3_256}\n")
check(0 "^Line 1: FOUND ${sha3_256} password\n$"
    --batch "${targets}" --type sha3-256 --wordlist "${small_words}")

# The util-linux script utility gives this CLI invocation a pseudoterminal.
if(SCRIPT)
    function(check_banner type digest banner)
        execute_process(
            COMMAND "${CMAKE_COMMAND}" -E env
                "HASHCRACKER_CLI=${CLI}" "HASHCRACKER_WORDLIST=${small_words}"
                "HASHCRACKER_TYPE=${type}" "HASHCRACKER_TARGET=${digest}"
                "${SCRIPT}" -q -e -c
                [=["$HASHCRACKER_CLI" --type "$HASHCRACKER_TYPE" --hash "$HASHCRACKER_TARGET" --wordlist "$HASHCRACKER_WORDLIST" --threads 4]=]
                /dev/null
            RESULT_VARIABLE status OUTPUT_VARIABLE stdout ERROR_VARIABLE stderr
        )
        string(ASCII 27 escape)
        string(FIND "${stdout}" "${escape}[36m" color)
        string(FIND "${stdout}" "${banner}" label)
        if(NOT status STREQUAL "0" OR color EQUAL -1 OR label EQUAL -1 OR
           NOT stdout MATCHES "Dictionary 4 threads")
            message(FATAL_ERROR "Expected a colored banner with [${banner}]
${stdout}${stderr}")
        endif()
    endfunction()

    check_banner(auto "${password}" "SHA256 (automatic guess, ambiguous with SHA3-256)")
    check_banner(sha3-256 "${sha3_256}" "SHA3-256 (explicit selection)")
endif()
