/* config.cmake - Used by CMake to generate final configuration header */

#ifndef LDNS_CONFIG_H
#define LDNS_CONFIG_H

#cmakedefine HAVE_ARPA_INET_H 1
#cmakedefine HAVE_ASCTIME_R 1
#cmakedefine HAVE_B64_NTOP 1
#cmakedefine HAVE_B64_PTON 1
#cmakedefine HAVE_BASETSD_H 1
#cmakedefine HAVE_CONF_MODULES_UNLOAD 1
#cmakedefine HAVE_CRYPTO_CLEANUP_ALL_EX_DATA 1
#cmakedefine HAVE_CRYPTO_MEMCMP 1
#cmakedefine HAVE_CTIME_R 1
#cmakedefine01 HAVE_DECL_INET_NTOP
#cmakedefine01 HAVE_DECL_INET_PTON
#cmakedefine HAVE_DSA_GET0_KEY 1
#cmakedefine HAVE_DSA_GET0_PQG 1
#cmakedefine HAVE_DSA_SIG_GET0 1
#cmakedefine HAVE_DSA_SIG_SET0 1
#cmakedefine HAVE_ECDSA_SIG_GET0 1
#cmakedefine HAVE_ENDPROTOENT 1
#cmakedefine HAVE_ENDSERVENT 1
#cmakedefine HAVE_ENGINE_CLEANUP 1
#cmakedefine HAVE_ENGINE_FREE 1
#cmakedefine HAVE_ERR_FREE_STRINGS 1
#cmakedefine HAVE_ERR_LOAD_CRYPTO_STRINGS 1
#cmakedefine HAVE_EVP_CLEANUP 1
#cmakedefine HAVE_EVP_DSS1 1
#cmakedefine HAVE_EVP_MD_CTX_NEW 1
#cmakedefine HAVE_EVP_PKEY_BASE_ID 1
#cmakedefine HAVE_EVP_PKEY_GET_BASE_ID 1
#cmakedefine HAVE_EVP_PKEY_KEYGEN 1
#cmakedefine HAVE_EVP_SHA256 1
#cmakedefine HAVE_EVP_SHA384 1
#cmakedefine HAVE_EVP_SHA512 1
#cmakedefine HAVE_FCNTL 1
#cmakedefine HAVE_FORK_AVAILABLE 1
#cmakedefine HAVE_GETADDRINFO 1
#cmakedefine HAVE_GMTIME_R 1
#cmakedefine HAVE_INET_ATON 1
#cmakedefine HAVE_INET_NTOP 1
#cmakedefine HAVE_INET_PTON 1
#cmakedefine HAVE_ISASCII 1
#cmakedefine HAVE_ISBLANK 1
#cmakedefine HAVE_LOCALTIME_R 1
#cmakedefine HAVE_MEMMOVE 1
#cmakedefine HAVE_NETDB_H 1
#cmakedefine HAVE_NETINET_IN_H 1
#cmakedefine HAVE_OPENSSL_CONF_H 1
#cmakedefine HAVE_OPENSSL_ENGINE_H 1
#cmakedefine HAVE_OPENSSL_EVP_H 1
#cmakedefine HAVE_OPENSSL_INIT_CRYPTO 1
#cmakedefine HAVE_OPENSSL_INIT_SSL 1
#cmakedefine HAVE_OPENSSL_SSL_H 1
#cmakedefine HAVE_POLL 1
#cmakedefine HAVE_RANDOM 1
#cmakedefine HAVE_SLEEP 1
#cmakedefine HAVE_SNPRINTF 1
#cmakedefine HAVE_SSL 1
#cmakedefine HAVE_STDBOOL_H 1
#cmakedefine HAVE_STDINT_H 1
#cmakedefine HAVE_STRINGS_H 1
#cmakedefine HAVE_STRLCPY 1
#cmakedefine HAVE_STRTOUL 1
#cmakedefine HAVE_SYMLINK 1
#cmakedefine HAVE_SYS_PARAM_H 1
#cmakedefine HAVE_SYS_SOCKET_H 1
#cmakedefine HAVE_TARGETCONDITIONALS_H 1
#cmakedefine HAVE_TIMEGM 1
#cmakedefine HAVE_TIME_H 1
#cmakedefine HAVE_UNISTD_H 1
#cmakedefine HAVE_WINDOWS_H 1
#cmakedefine HAVE_WINSOCK2_H 1
#cmakedefine HAVE_WS2TCPIP_H 1

#cmakedefine RRTYPE_AMTRELAY
#cmakedefine RRTYPE_AVC
#cmakedefine RRTYPE_CLA_IPN
#cmakedefine RRTYPE_DOA
#cmakedefine RRTYPE_DSYNC
#cmakedefine RRTYPE_HHIT_BRID
#cmakedefine RRTYPE_NINFO
#cmakedefine RRTYPE_OPENPGPKEY
#cmakedefine RRTYPE_RESINFO
#cmakedefine RRTYPE_RKEY
#cmakedefine RRTYPE_SVCB_HTTPS
#cmakedefine RRTYPE_TA
#cmakedefine STDC_HEADERS 1
#cmakedefine STDERR_MSGS 1
#cmakedefine USE_DANE 1
#cmakedefine USE_DANE_TA_USAGE 1
#cmakedefine USE_DANE_VERIFY 1
#cmakedefine USE_DSA 1
#cmakedefine USE_ECDSA 1
#cmakedefine USE_ED25519 1
#cmakedefine USE_ED448 1
#cmakedefine USE_GOST 1
#cmakedefine USE_SHA2 1
#cmakedefine USE_WINSOCK 1
#cmakedefine WORDS_BIGENDIAN 1

#cmakedefine in_port_t uint16_t
#cmakedefine in_addr_t @in_addr_t@
