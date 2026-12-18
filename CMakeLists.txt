cmake_minimum_required(VERSION 4.1)
project(ldns)

include(CheckCSourceCompiles)
include(CheckIncludeFile)
include(CheckIncludeFiles)
include(CheckSymbolExists)
include(CheckLibraryExists)
include(CheckTypeSize)
include(TestBigEndian)

if(WIN32 AND NOT MSVC AND DEFINED OPENSSL_ROOT_DIR)
    if(CMAKE_SIZEOF_VOID_P EQUAL 8)
        set(_openssl_arch "x64")
    else()
        set(_openssl_arch "x86")
    endif()
    if(OPENSSL_MSVC_STATIC_RT)
        set(_openssl_rt "MT")
    else()
        set(_openssl_rt "MD")
    endif()
    if(CMAKE_BUILD_TYPE STREQUAL "Debug")
        set(_openssl_rt "${_openssl_rt}d")
    endif()
    set(_openssl_vc_libdir "${OPENSSL_ROOT_DIR}/lib/VC/${_openssl_arch}/${_openssl_rt}")
    if(EXISTS "${_openssl_vc_libdir}" AND NOT EXISTS "${OPENSSL_ROOT_DIR}/lib/libcrypto.lib")
        find_library(LIB_EAY NAMES libcrypto libeay32 HINTS "${_openssl_vc_libdir}" NO_DEFAULT_PATH)
        find_library(SSL_EAY NAMES libssl ssleay32 HINTS "${_openssl_vc_libdir}" NO_DEFAULT_PATH)
    endif()
endif()

find_package(OpenSSL REQUIRED)

set(CMAKE_REQUIRED_INCLUDES "${OPENSSL_INCLUDE_DIR}")
set(CMAKE_REQUIRED_LIBRARIES "${OPENSSL_LIBRARIES}")
set(CMAKE_EXTRA_INCLUDE_FILES "sys/socket.h")

check_include_file(arpa/inet.h HAVE_ARPA_INET_H)
check_include_file(TargetConditionals.h HAVE_TARGETCONDITIONALS_H)
check_include_file(openssl/ssl.h HAVE_OPENSSL_SSL_H)
check_include_file(openssl/evp.h HAVE_OPENSSL_EVP_H)
check_include_file(openssl/engine.h HAVE_OPENSSL_ENGINE_H)
check_include_file(openssl/conf.h HAVE_OPENSSL_CONF_H)
check_symbol_exists(b64_ntop resolv.h HAVE_B64_NTOP)
check_symbol_exists(b64_pton resolv.h HAVE_B64_PTON)
check_symbol_exists(CONF_modules_unload openssl/conf.h HAVE_CONF_MODULES_UNLOAD)
check_symbol_exists(CRYPTO_cleanup_all_ex_data openssl/crypto.h HAVE_CRYPTO_CLEANUP_ALL_EX_DATA)
check_symbol_exists(CRYPTO_memcmp openssl/crypto.h HAVE_CRYPTO_MEMCMP)
check_symbol_exists(DSA_get0_key openssl/dsa.h HAVE_DSA_GET0_KEY)
check_symbol_exists(DSA_get0_pqg openssl/dsa.h HAVE_DSA_GET0_PQG)
check_symbol_exists(DSA_SIG_get0 openssl/dsa.h HAVE_DSA_SIG_GET0)
check_symbol_exists(DSA_SIG_set0 openssl/dsa.h HAVE_DSA_SIG_SET0)
check_symbol_exists(ECDSA_SIG_get0 openssl/ecdsa.h HAVE_ECDSA_SIG_GET0)
check_symbol_exists(endprotoent netdb.h HAVE_ENDPROTOENT)
check_symbol_exists(endservent netdb.h HAVE_ENDSERVENT)
check_symbol_exists(ENGINE_cleanup openssl/engine.h HAVE_ENGINE_CLEANUP)
check_symbol_exists(ENGINE_free openssl/engine.h HAVE_ENGINE_FREE)
check_symbol_exists(ERR_free_strings openssl/err.h HAVE_ERR_FREE_STRINGS)
check_symbol_exists(ERR_load_crypto_strings openssl/err.h HAVE_ERR_LOAD_CRYPTO_STRINGS)
check_symbol_exists(EVP_cleanup openssl/evp.h HAVE_EVP_CLEANUP)
check_symbol_exists(EVP_dss1 openssl/evp.h HAVE_EVP_DSS1)
check_symbol_exists(EVP_MD_CTX_new openssl/evp.h HAVE_EVP_MD_CTX_NEW)
check_symbol_exists(EVP_PKEY_base_id openssl/evp.h HAVE_EVP_PKEY_BASE_ID)
check_symbol_exists(EVP_PKEY_get_base_id openssl/evp.h HAVE_EVP_PKEY_GET_BASE_ID)
check_symbol_exists(EVP_PKEY_keygen openssl/evp.h HAVE_EVP_PKEY_KEYGEN)
check_symbol_exists(EVP_sha256 "openssl/evp.h" HAVE_EVP_SHA256)
check_symbol_exists(EVP_sha384 openssl/evp.h HAVE_EVP_SHA384)
check_symbol_exists(EVP_sha512 openssl/evp.h HAVE_EVP_SHA512)
check_symbol_exists(OPENSSL_init_crypto openssl/crypto.h HAVE_OPENSSL_INIT_CRYPTO)
check_symbol_exists(OPENSSL_init_ssl openssl/ssl.h HAVE_OPENSSL_INIT_SSL)
check_symbol_exists(fcntl unistd.h;fcntl.h HAVE_FCNTL)
check_include_file(inttypes.h HAVE_INTTYPES_H)
check_include_file(netdb.h HAVE_NETDB_H)
check_include_file(netinet/in.h HAVE_NETINET_IN_H)
check_symbol_exists(in_addr_t arpa/inet.h HAVE_IN_ADDR_T)
check_symbol_exists(in_port_t netinet/in.h HAVE_IN_PORT_T)
check_symbol_exists(poll poll.h HAVE_POLL)
check_symbol_exists(random stdlib.h HAVE_RANDOM)
check_symbol_exists(sleep unistd.h HAVE_SLEEP)
check_symbol_exists(symlink unistd.h HAVE_SYMLINK)
check_symbol_exists(timegm time.h HAVE_TIMEGM)
check_symbol_exists(gmtime_r time.h HAVE_GMTIME_R)
check_symbol_exists(asctime_r time.h HAVE_ASCTIME_R)
check_symbol_exists(ctime_r time.h HAVE_CTIME_R)
check_symbol_exists(localtime_r time.h HAVE_LOCALTIME_R)
check_symbol_exists(isblank ctype.h HAVE_ISBLANK)
check_symbol_exists(isascii ctype.h HAVE_ISASCII)
check_symbol_exists(snprintf stdio.h HAVE_SNPRINTF)
check_symbol_exists(inet_pton arpa/inet.h HAVE_INET_PTON)
check_symbol_exists(inet_ntop arpa/inet.h HAVE_INET_NTOP)
if(HAVE_INET_PTON)
    set(HAVE_DECL_INET_PTON 1)
endif()
if(HAVE_INET_NTOP)
    set(HAVE_DECL_INET_NTOP 1)
endif()
check_symbol_exists(inet_aton arpa/inet.h HAVE_INET_ATON)
check_symbol_exists(memmove string.h HAVE_MEMMOVE)
check_include_file(stdbool.h HAVE_STDBOOL_H)
check_include_file(stdint.h HAVE_STDINT_H)
check_symbol_exists(strlcpy string.h HAVE_STRLCPY)
check_symbol_exists(strtoul stdlib.h HAVE_STRTOUL)
check_symbol_exists(getaddrinfo "sys/types.h;sys/socket.h;netdb.h" HAVE_GETADDRINFO)
if(NOT HAVE_GETADDRINFO)
	set(CMAKE_REQUIRED_LIBRARIES "ws2_32")
    check_symbol_exists(getaddrinfo "winsock2.h;ws2tcpip.h" HAVE_GETADDRINFO_WIN)
	if(HAVE_GETADDRINFO_WIN)
		set(HAVE_GETADDRINFO ON)
	endif()
endif()
if(NOT HAVE_IN_ADDR_T)
	set(in_addr_t "uint32_t")
endif()
check_type_size(socklen_t SOCKLEN_T)
if(NOT HAVE_SOCKLEN_T)
    set(CMAKE_EXTRA_INCLUDE_FILES "ws2tcpip.h")
    check_type_size(socklen_t SOCKLEN_T)
endif()
check_type_size(ssize_t HAVE_SSIZE_T)
if(NOT HAVE_SSIZE_T)
	set(CMAKE_EXTRA_INCLUDE_FILES "BaseTsd.h")
	check_type_size(SSIZE_T HAVE_BASETSD_H)
endif()
if (NOT HAVE_IN_PORT_T)
	set(in_port_t ON)
endif()
set(HAVE_SSL ${OPENSSL_FOUND})
check_include_file(time.h HAVE_TIME_H)
check_include_files("stdlib.h;stddef.h" HAVE_STDC_H)
check_include_file(strings.h HAVE_STRINGS_H)
check_include_file(sys/param.h HAVE_SYS_PARAM_H)
check_include_file(sys/socket.h HAVE_SYS_SOCKET_H)
check_include_file(sys/time.h HAVE_SYS_TIME_H)
check_include_file(sys/types.h HAVE_SYS_TYPES_H)
check_include_file(windows.h HAVE_WINDOWS_H)
check_include_file(winsock2.h HAVE_WINSOCK2_H)
check_include_file(ws2tcpip.h HAVE_WS2TCPIP_H)
check_include_file(unistd.h HAVE_UNISTD_H)

if (NOT HAVE_STRINGS_H)
	check_include_file(string.h HAVE_STRING_H)
	if(HAVE_STRING_H)
		file(WRITE ${CMAKE_CURRENT_BINARY_DIR}/strings.h "#include <string.h>")
		install(FILES ${CMAKE_CURRENT_BINARY_DIR}/strings.h DESTINATION include)
	endif()
endif()

if (NOT HAVE_SYS_TIME_H AND HAVE_TIME_H)
	file(MAKE_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}/sys)
	file(WRITE ${CMAKE_CURRENT_BINARY_DIR}/sys/time.h "#include <time.h>")
	install(FILES ${CMAKE_CURRENT_BINARY_DIR}/sys/time.h DESTINATION include/sys)
endif()

if (NOT HAVE_UNISTD_H)
	file(WRITE ${CMAKE_CURRENT_BINARY_DIR}/unistd.h "")
	install(FILES ${CMAKE_CURRENT_BINARY_DIR}/unistd.h DESTINATION include)
endif()

check_c_source_compiles("#include <stdio.h>
  void f (char *format, ...) __attribute__ ((format (printf, 1, 2)));
  void (*pf) (char *format, ...) __attribute__ ((format (printf, 1, 2)));
int main(void) { return 0; }"
HAVE_ATTR_FORMAT)
check_c_source_compiles("#include <stdio.h>
  void f (char *u __attribute__((unused)));
int main (void) { return 0; }"
HAVE_ATTR_UNUSED)

check_c_source_compiles("#include <unistd.h>
int main(void) { (void)fork(); return 0; }"
HAVE_FORK_AVAILABLE)

test_big_endian(WORDS_BIGENDIAN)

option(ENABLE_DRAFT_RRTYPES "Enable all draft RR types" OFF)
option(RRTYPE_AMTRELAY "Enables RR type AMTRELAY" ON)
option(RRTYPE_AVC "Enables RR type AVC." OFF)
option(RRTYPE_CLA_IPN "Enables draft RR types CLA and IPN" OFF)
option(RRTYPE_DOA "Enables draft RR type DOA" OFF)
option(RRTYPE_DSYNC "Enables RR type DSYNC" ON)
option(RRTYPE_HHIT_BRID "Enables draft RR types HHIT and BRID" OFF)
option(RRTYPE_NINFO "Enables RR type NINFO" OFF)
option(RRTYPE_OPENPGPKEY "Enables RR type OPENPGPKEY" ON)
option(RRTYPE_RESINFO "Enables RR type RESINFO" ON)
option(RRTYPE_RKEY "Enables RR type RKEY" OFF)
option(RRTYPE_SVCB_HTTPS "Enables RR types SVCB and HTTPS" ON)
option(RRTYPE_TA "Enables RR type TA" OFF)
if(ENABLE_DRAFT_RRTYPES)
    set(RRTYPE_NINFO ON)
    set(RRTYPE_RKEY ON)
    set(RRTYPE_TA ON)
    set(RRTYPE_AVC ON)
    set(RRTYPE_DOA ON)
    set(RRTYPE_CLA_IPN ON)
    set(RRTYPE_HHIT_BRID ON)
endif()
option(STDERR_MSGS "Enables printing messages to stderr" ON)
option(USE_DANE "enable DANE support" ON)
option(USE_DANE_VERIFY "enable DANE verify support" ON)
option(USE_DANE_TA_USAGE "enable DANE-TA usage type support" ON)
option(USE_DSA "enable DSA support" ON)
option(USE_ECDSA "enable ECDSA support" ON)
option(USE_ED25519 "enable ED25519 support" ON)
option(USE_ED448 "enable ED448 support" ON)
option(USE_GOST "enable GOST support" ON)
option(USE_SHA2 "enable SHA2 suite support" ON)

if(HAVE_WINDOWS_H)
    set(USE_WINSOCK 1)
endif()
if(HAVE_STDC_H)
    set(STDC_HEADERS 1)
endif()

if(USE_GOST AND NOT HAVE_ENGINE_FREE)
    message(SEND_ERROR "OpenSSL does not support GOST (ENGINE deprecated): please upgrade OpenSSL or rerun CMake with -DUSE_GOST=OFF")
endif()

if(USE_ECDSA)
    check_symbol_exists(NID_X9_62_prime256v1 "openssl/evp.h" CAN_USE_ECDSA)
    check_symbol_exists(NID_secp384r1 "openssl/evp.h" CAN_USE_ECDSA2)
    if(NOT (CAN_USE_ECDSA AND CAN_USE_ECDSA2))
        message(SEND_ERROR "OpenSSL does not support ECDSA curves: please upgrade OpenSSL or rerun CMake with -DUSE_ECDSA=OFF")
    endif()
endif()
if(USE_ED25519)
    check_symbol_exists(NID_ED25519 "openssl/evp.h" CAN_USE_ED25519)
    if(NOT CAN_USE_ED25519)
        message(SEND_ERROR "OpenSSL does not support ED25519 curves: please upgrade OpenSSL or rerun CMake with -DUSE_ED25519=OFF")
    endif()
endif()
if(USE_ED448)
    check_symbol_exists(NID_ED448 "openssl/evp.h" CAN_USE_ED448)
    if(NOT CAN_USE_ED448)
        message(SEND_ERROR "OpenSSL does not support ED448 curves: please upgrade OpenSSL or rerun CMake with -DUSE_ED448=OFF")
    endif()
endif()

if(${HAVE_ATTR_FORMAT})
    set(ldns_build_config_have_attr_format 1)
else()
    set(ldns_build_config_have_attr_format 0)
endif()
if(${HAVE_ATTR_UNUSED})
    set(ldns_build_config_have_attr_unused 1)
else()
    set(ldns_build_config_have_attr_unused 0)
endif()
if(${HAVE_SOCKLEN_T})
    set(ldns_build_config_have_socklen_t 1)
else()
    set(ldns_build_config_have_socklen_t 0)
endif()
if(${USE_DANE})
    set(ldns_build_config_use_dane 1)
else()
    set(ldns_build_config_use_dane 0)
endif()
if(${USE_DSA})
    set(ldns_build_config_use_dsa 1)
else()
    set(ldns_build_config_use_dsa 0)
endif()
if(${USE_ED25519})
    set(ldns_build_config_use_ed25519 1)
else()
    set(ldns_build_config_use_ed25519 0)
endif()
if(${USE_ED448})
    set(ldns_build_config_use_ed448 1)
else()
    set(ldns_build_config_use_ed448 0)
endif()
if(${HAVE_B32_PTON})
    set(ldns_build_config_have_b32_pton 1)
else()
    set(ldns_build_config_have_b32_pton 0)
endif()
if(${HAVE_B32_NTOP})
    set(ldns_build_config_have_b32_ntop 1)
else()
    set(ldns_build_config_have_b32_ntop 0)
endif()
if(${HAVE_INTTYPES_H})
    set(include_inttypes_h "#include <inttypes.h>")
    set(ldns_build_config_have_inttypes_h 1)
else()
    set(ldns_build_config_have_inttypes_h 0)
endif()
if(${HAVE_SYS_SOCKET_H})
    set(include_sys_socket_h "#include <sys/socket.h>")
endif()
if(${HAVE_SYS_TYPES_H})
    set(include_systypes_h "#include <sys/types.h>")
endif()
if(${HAVE_UNISTD_H})
    set(include_unistd_h "#include <unistd.h>")
endif()
if(${HAVE_SSL})
    set(ldns_build_config_have_ssl 1)
else()
    set(ldns_build_config_have_ssl 0)
endif()

set(LDNS_VERSION_MAJOR "1")
set(LDNS_VERSION_MINOR "9")
set(LDNS_VERSION_MICRO "2")
set(LDNS_VERSION "${LDNS_VERSION_MAJOR}.${LDNS_VERSION_MINOR}.${LDNS_VERSION_MICRO}")
set(PACKAGE_VERSION "${LDNS_VERSION}")

configure_file(config.cmake ldns/config.h)
configure_file(ldns/util.h.in ldns/util.h)
configure_file(ldns/common.h.in ldns/common.h)
configure_file(ldns/net.h.in ldns/net.h)

file(APPEND ${CMAKE_CURRENT_BINARY_DIR}/ldns/config.h "
#include <stdio.h>
#include <string.h>
#ifdef HAVE_UNISTD_H
#include <unistd.h>
#endif
#include <assert.h>

#if defined(HAVE_B64_PTON) || defined(HAVE_B64_NTOP)
#include <resolv.h>
#endif

#ifndef HAVE_STRINGS_H
#define strcasecmp _stricmp
#define strncasecmp _strnicmp
#endif

#ifndef LITTLE_ENDIAN
#define LITTLE_ENDIAN 1234
#endif

#ifndef BIG_ENDIAN
#define BIG_ENDIAN 4321
#endif

#ifndef BYTE_ORDER
#ifdef WORDS_BIGENDIAN
#define BYTE_ORDER BIG_ENDIAN
#else
#define BYTE_ORDER LITTLE_ENDIAN
#endif /* WORDS_BIGENDIAN */
#endif /* BYTE_ORDER */

#if STDC_HEADERS
#include <stdlib.h>
#include <stddef.h>
#endif

#ifdef HAVE_STDINT_H
#include <stdint.h>
#endif

#ifdef HAVE_SYS_SOCKET_H
#include <sys/socket.h>
#endif

#ifdef HAVE_NETINET_IN_H
#include <netinet/in.h>
#endif

#ifdef HAVE_ARPA_INET_H
#include <arpa/inet.h>
#endif

#ifdef HAVE_WINSOCK2_H
#include <winsock2.h>
#endif

#ifdef HAVE_WINDOWS_H
struct timezone;
int gettimeofday(struct timeval *tp, struct timezone *tzp);
#endif

#ifdef HAVE_WS2TCPIP_H
#include <ws2tcpip.h>
#define FD_SET_T (u_int)
#define HAVE_INET_PTON
#define HAVE_INET_NTOP
#define inet_pton InetPton
#define inet_ntop InetNtop
#endif

#ifdef HAVE_BASETSD_H
#if !defined(ssize_t) && !defined(_SSIZE_T_DEFINED)
#include <BaseTsd.h>
typedef SSIZE_T ssize_t;
#define _SSIZE_T_DEFINED
#endif
#endif
")

file(APPEND ${CMAKE_CURRENT_BINARY_DIR}/ldns/config.h "
#ifdef __cplusplus
extern \"C\" {
#endif

#if !defined(LDNS_API) && defined(_WIN32) && !defined(LDNS_STATIC)
#  if defined(ldns_EXPORTS) || defined(DLL_EXPORT)
#    define LDNS_API __declspec(dllexport)
#  elif !defined(HAVE_CONFIG_H) || defined(IS_CMAKE_BUILD)
#    define LDNS_API __declspec(dllimport)
#  else
#    define LDNS_API
#  endif
#elif !defined(LDNS_API)
#  define LDNS_API
#endif

LDNS_API int ldns_b64_ntop(uint8_t const *src, size_t srclength,
		  char *target, size_t targsize);
/**
 * calculates the size needed to store the result of b64_ntop
 */
/*@unused@*/
static inline size_t ldns_b64_ntop_calculate_size(size_t srcsize)
{
	return ((((srcsize + 2) / 3) * 4) + 1);
}
LDNS_API int ldns_b64_pton(char const *src, uint8_t *target, size_t targsize);
/**
 * calculates the size needed to store the result of ldns_b64_pton
 */
/*@unused@*/
static inline size_t ldns_b64_pton_calculate_size(size_t srcsize)
{
	return (((((srcsize + 3) / 4) * 3)) + 1);
}

#ifndef HAVE_SLEEP
/* use windows sleep, in millisecs, instead */
#define sleep(x) Sleep((x)*1000)
#endif

#ifndef HAVE_RANDOM
#define srandom(x) srand(x)
#define random() rand()
#endif

#ifndef HAVE_TIMEGM
#include <time.h>
time_t timegm (struct tm *tm);
#endif /* !TIMEGM */
#ifndef HAVE_GMTIME_R
struct tm *gmtime_r(const time_t *timep, struct tm *result);
#endif
#ifndef HAVE_ASCTIME_R
char *asctime_r(const struct tm *tm, char *buf);
#endif
#ifndef HAVE_LOCALTIME_R
struct tm *localtime_r(const time_t *timep, struct tm *result);
#endif
#ifndef HAVE_ISBLANK
int isblank(int c);
#endif /* !HAVE_ISBLANK */
#ifndef HAVE_ISASCII
int isascii(int c);
#endif /* !HAVE_ISASCII */
#ifndef HAVE_SNPRINTF
#include <stdarg.h>
int snprintf (char *str, size_t count, const char *fmt, ...);
int vsnprintf (char *str, size_t count, const char *fmt, va_list arg);
#endif /* HAVE_SNPRINTF */
#if !defined(HAVE_INET_PTON) && !HAVE_DECL_INET_PTON
int inet_pton(int af, const char* src, void* dst);
#endif /* HAVE_INET_PTON */
#if !defined(HAVE_INET_NTOP) && !HAVE_DECL_INET_NTOP
const char *inet_ntop(int af, const void *src, char *dst, size_t size);
#endif
#ifndef HAVE_INET_ATON
int inet_aton(const char *cp, struct in_addr *addr);
#endif
#ifndef HAVE_MEMMOVE
void *memmove(void *dest, const void *src, size_t n);
#endif
#ifndef HAVE_STRLCPY
size_t strlcpy(char *dst, const char *src, size_t siz);
#endif

#ifdef USE_WINSOCK
#define SOCK_INVALID ((INT_PTR)INVALID_SOCKET)
#define close_socket(_s) do { if (_s != SOCK_INVALID) {closesocket(_s); _s = -1;} } while(0)
#else
#define SOCK_INVALID -1
#define close_socket(_s) do { if (_s != SOCK_INVALID) {close(_s >= -1 ? _s : -1); _s = -1;} } while(0)
#endif

#ifndef PACKAGE_NAME
#define PACKAGE_NAME \"ldns\"
#endif
#ifndef PACKAGE_VERSION
#define PACKAGE_VERSION \"${PACKAGE_VERSION}\"
#endif
#ifdef _WIN32
#include <io.h>
#include <process.h>
#include <fcntl.h>
#include <sys/stat.h>
#ifndef STDIN_FILENO
#define STDIN_FILENO 0
#endif
#ifndef S_IRUSR
#define S_IRUSR _S_IREAD
#endif
#ifndef S_IWUSR
#define S_IWUSR _S_IWRITE
#endif
#ifndef getpid
#define getpid _getpid
#endif
#ifndef HAVE_GETOPT_H
extern char *optarg;
extern int optind, opterr, optopt;
int getopt(int argc, char * const argv[], const char *optstring);
#endif
#endif
#ifdef __cplusplus
}
#endif
#ifndef HAVE_GETADDRINFO
#include \"compat/fake-rfc2553.h\"
#endif
#ifndef HAVE_STRTOUL
#define strtoul (unsigned long)strtol
#endif

#endif
")

if(NOT HAVE_B64_NTOP)
	list(APPEND COMPAT_SOURCES compat/b64_ntop.c)
endif()
if(NOT HAVE_B64_PTON)
	list(APPEND COMPAT_SOURCES compat/b64_pton.c)
endif()
if(HAVE_WINDOWS_H)
	list(APPEND COMPAT_SOURCES compat/gettimeofday.c)
endif()
if(NOT HAVE_STRLCPY)
	list(APPEND COMPAT_SOURCES compat/strlcpy.c)
endif()
if(NOT HAVE_LOCALTIME_R)
	list(APPEND COMPAT_SOURCES compat/localtime_r.c)
endif()
if(NOT HAVE_ASCTIME_R)
	list(APPEND COMPAT_SOURCES compat/asctime_r.c)
endif()
if(NOT HAVE_CTIME_R)
	list(APPEND COMPAT_SOURCES compat/ctime_r.c)
endif()
if(NOT HAVE_GMTIME_R)
	list(APPEND COMPAT_SOURCES compat/gmtime_r.c)
endif()
if(NOT HAVE_TIMEGM)
	list(APPEND COMPAT_SOURCES compat/timegm.c)
endif()
if(NOT HAVE_INET_ATON AND HAVE_SYS_PARAM_H)
	list(APPEND COMPAT_SOURCES compat/inet_aton.c)
endif()
if(NOT HAVE_INET_NTOP AND NOT HAVE_WS2TCPIP_H)
	list(APPEND COMPAT_SOURCES compat/inet_ntop.c)
endif()
if(NOT HAVE_INET_PTON AND NOT HAVE_WS2TCPIP_H)
	list(APPEND COMPAT_SOURCES compat/inet_pton.c)
endif()
if(NOT HAVE_GETADDRINFO)
	list(APPEND COMPAT_SOURCES compat/fake-rfc2553.c)
endif()
if(NOT HAVE_ISASCII)
	list(APPEND COMPAT_SOURCES compat/isascii.c)
endif()
if(NOT HAVE_ISBLANK)
	list(APPEND COMPAT_SOURCES compat/isblank.c)
endif()
if(NOT HAVE_MEMMOVE)
	list(APPEND COMPAT_SOURCES compat/memmove.c)
endif()
if(NOT HAVE_SNPRINTF)
	list(APPEND COMPAT_SOURCES compat/snprintf.c)
endif()

set(LDNS_SOURCES buffer.c dane.c dname.c dnssec.c dnssec_sign.c dnssec_verify.c dnssec_zone.c
duration.c edns.c error.c higher.c host2str.c host2wire.c keys.c net.c packet.c parse.c
radix.c rbtree.c rdata.c resolver.c rr.c rr_functions.c sha1.c sha2.c str2host.c
tsig.c update.c util.c wire2host.c zone.c ${COMPAT_SOURCES})

if(HAVE_WINDOWS_H)
	set(PLATFORM_LIBRARIES ws2_32)
else()
	set(PLATFORM_LIBRARIES resolv)
endif()

add_library(ldns SHARED ${LDNS_SOURCES})
add_library(ldns_static STATIC ${LDNS_SOURCES})
target_include_directories(ldns PRIVATE ${CMAKE_CURRENT_BINARY_DIR} ${CMAKE_SOURCE_DIR} ${OPENSSL_INCLUDE_DIR})
target_include_directories(ldns_static PRIVATE ${CMAKE_CURRENT_BINARY_DIR} ${CMAKE_SOURCE_DIR} ${OPENSSL_INCLUDE_DIR})
target_compile_definitions(ldns PRIVATE HAVE_CONFIG_H=1 IS_CMAKE_BUILD=1)
target_compile_definitions(ldns_static PRIVATE HAVE_CONFIG_H=1 IS_CMAKE_BUILD=1 PUBLIC LDNS_STATIC=1)
if(WIN32)
    target_compile_definitions(ldns PRIVATE _CRT_SECURE_NO_WARNINGS _CRT_NONSTDC_NO_DEPRECATE)
    target_compile_definitions(ldns_static PRIVATE _CRT_SECURE_NO_WARNINGS _CRT_NONSTDC_NO_DEPRECATE)
endif()
if(OPENSSL_FOUND AND OPENSSL_VERSION VERSION_GREATER_EQUAL "3.0.0")
    target_compile_definitions(ldns PRIVATE OPENSSL_API_COMPAT=10100)
    target_compile_definitions(ldns_static PRIVATE OPENSSL_API_COMPAT=10100)
endif()
target_link_libraries(ldns OpenSSL::SSL OpenSSL::Crypto ${PLATFORM_LIBRARIES})
target_link_libraries(ldns_static OpenSSL::SSL OpenSSL::Crypto ${PLATFORM_LIBRARIES})
install(TARGETS ldns ldns_static DESTINATION lib)
install(DIRECTORY ldns/ DESTINATION include/ldns FILES_MATCHING PATTERN "*.h")
install(DIRECTORY ${CMAKE_BINARY_DIR}/ldns/ DESTINATION include/ldns FILES_MATCHING PATTERN "*.h")
