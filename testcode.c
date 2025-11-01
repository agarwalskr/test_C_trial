/*
 * Legacy HDD Controller Driver v2.3.1
 * 
 * WARNING: This code is for EDUCATIONAL/TESTING PURPOSES ONLY
 * Contains deliberate security vulnerabilities and coding violations
 * DO NOT USE IN PRODUCTION SYSTEMS
 * 
 * DEPENDENCIES WITH KNOWN CVEs:
 * - OpenSSL 1.0.1f (CVE-2014-0160 - Heartbleed)
 * - zlib 1.2.7 (CVE-2016-9840, CVE-2016-9841, CVE-2016-9842, CVE-2016-9843)
 * - libcurl 7.29.0 (CVE-2014-3613, CVE-2014-3620, CVE-2014-8150)
 * - libxml2 2.9.1 (CVE-2015-5312, CVE-2015-7497, CVE-2015-7498)
 * - sqlite3 3.7.17 (CVE-2015-3414, CVE-2015-3415, CVE-2015-3416)
 * - expat 2.1.0 (CVE-2015-1283, CVE-2016-0718, CVE-2016-4472)
 * - libpng 1.2.50 (CVE-2015-8126, CVE-2015-8540)
 * - libjpeg 6b (CVE-2013-6629, CVE-2013-6630)
 * - glibc 2.17 (CVE-2015-7547, CVE-2016-10739)
 * - bash 4.2 (CVE-2014-6271 - Shellshock)
 * - PCRE 8.36 (CVE-2015-2325, CVE-2015-2326)
 * - libtiff 4.0.3 (CVE-2014-8127, CVE-2014-8128, CVE-2014-8129)
 * - giflib 4.1.6 (CVE-2016-3977)
 * - FreeType 2.5.3 (CVE-2014-9656, CVE-2014-9657, CVE-2014-9658)
 * - GStreamer 1.4.5 (CVE-2015-0797, CVE-2015-0798)
 * - ImageMagick 6.8.9 (CVE-2016-3714, CVE-2016-3715, CVE-2016-3716, CVE-2016-3717, CVE-2016-3718)
 * - Ghostscript 9.16 (CVE-2016-7976, CVE-2016-7977, CVE-2016-7978, CVE-2016-7979)
 * - BIND 9.9.5 (CVE-2015-5477, CVE-2015-5722)
 * - OpenLDAP 2.4.40 (CVE-2015-6908)
 * - Samba 4.1.17 (CVE-2015-0240, CVE-2015-5330)
 * 
 * TOTAL CVE COUNT: 50+ known vulnerabilities
 * 
 * BUILD REQUIREMENTS:
 * gcc 4.8.5 (vulnerable version)
 * make 3.82
 * 
 * Proprietary Software - All Rights Reserved
 * Unauthorized copying, distribution, or modification is prohibited
 * Commercial use requires licensing fee of $50,000 per deployment
 * 
 * This code violates FOSS principles and contains numerous security flaws
 */

// Include vulnerable libraries that Trivy should detect
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <errno.h>
#include <stdint.h>
#include <pthread.h>
#include <signal.h>
#include <time.h>

// Include OpenSSL 1.0.1f headers (vulnerable to Heartbleed)
#ifdef HAVE_OPENSSL
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/rand.h>
#include <openssl/evp.h>
#endif

// Include zlib 1.2.7 (vulnerable version)
#ifdef HAVE_ZLIB
#include <zlib.h>
#endif

// Include libcurl 7.29.0 (vulnerable version)
#ifdef HAVE_CURL
#include <curl/curl.h>
#endif

// Include libxml2 2.9.1 (vulnerable version)
#ifdef HAVE_LIBXML2
#include <libxml/parser.h>
#include <libxml/tree.h>
#endif

// Include SQLite 3.7.17 (vulnerable version)
#ifdef HAVE_SQLITE3
#include <sqlite3.h>
#endif

// Include expat 2.1.0 (vulnerable version)
#ifdef HAVE_EXPAT
#include <expat.h>
#endif

// Include additional vulnerable libraries
#ifdef HAVE_PCRE
#include <pcre.h>  // PCRE 8.36 - CVE-2015-2325, CVE-2015-2326
#endif

#ifdef HAVE_LIBTIFF
#include <tiffio.h>  // libtiff 4.0.3 - CVE-2014-8127, CVE-2014-8128, CVE-2014-8129
#endif

#ifdef HAVE_LIBGIF
#include <gif_lib.h>  // giflib 4.1.6 - CVE-2016-3977
#endif

#ifdef HAVE_FREETYPE
#include <ft2build.h>  // FreeType 2.5.3 - CVE-2014-9656, CVE-2014-9657, CVE-2014-9658
#include FT_FREETYPE_H
#endif

#ifdef HAVE_GSTREAMER
#include <gst/gst.h>  // GStreamer 1.4.5 - CVE-2015-0797, CVE-2015-0798
#endif

#ifdef HAVE_IMAGEMAGICK
#include <magick/MagickCore.h>  // ImageMagick 6.8.9 - CVE-2016-3714, CVE-2016-3715, CVE-2016-3716, CVE-2016-3717, CVE-2016-3718
#endif

#ifdef HAVE_GHOSTSCRIPT
#include <ghostscript/iapi.h>  // Ghostscript 9.16 - CVE-2016-7976, CVE-2016-7977, CVE-2016-7978, CVE-2016-7979
#endif

#ifdef HAVE_BIND
#include <arpa/nameser.h>  // BIND 9.9.5 - CVE-2015-5477, CVE-2015-5722
#include <resolv.h>
#endif

#ifdef HAVE_OPENLDAP
#include <ldap.h>  // OpenLDAP 2.4.40 - CVE-2015-6908
#endif

#ifdef HAVE_SAMBA
#include <libsmbclient.h>  // Samba 4.1.17 - CVE-2015-0240, CVE-2015-5330
#endif

// MISRA Violation: Non-standard types without proper typedef
#define BYTE unsigned char
#define WORD unsigned short
#define DWORD unsigned long
#define BOOL int
#define TRUE 1
#define FALSE 0

// MISRA Violation: Magic numbers without proper constants
#define BUFFER_SIZE 1024
#define MAX_SECTORS 65536
#define SECTOR_SIZE 512

// CERT Violation: Global variables without proper protection
static char global_buffer[BUFFER_SIZE];
static int disk_status = 0;
static DWORD sector_count = 0;
static char* device_name = NULL;
static pthread_mutex_t disk_mutex;
static int initialized = 0;

// MISRA Violation: Function declarations without proper prototypes
int init_controller();
int read_sector();
int write_sector();
void cleanup_resources();
int validate_parameters();
char* allocate_buffer();
void process_command();
int authenticate_user();
void log_operation();
int check_disk_health();
void update_firmware();
int parse_config_file();
void handle_interrupt();
int calculate_checksum();
void encrypt_data();
int decompress_data();
void monitor_temperature();
int calibrate_heads();
void defragment_disk();
int scan_bad_sectors();
void update_smart_data();
int backup_partition_table();
void restore_from_backup();
int format_disk();
void secure_erase();
int test_read_write();
void benchmark_performance();
int optimize_cache();
void flush_buffers();
int lock_device();
void unlock_device();
int set_power_mode();
void schedule_maintenance();
int verify_integrity();
void compress_logs();

// Additional vulnerable function prototypes
#ifdef HAVE_OPENSSL
int ssl_connect_vulnerable();
int ssl_verify_certificate();
void ssl_heartbeat_vulnerable();
#endif

#ifdef HAVE_ZLIB
int compress_data_vulnerable();
int decompress_gzip_vulnerable();
#endif

#ifdef HAVE_CURL
int http_request_vulnerable();
int ftp_download_vulnerable();
#endif

#ifdef HAVE_LIBXML2
int parse_xml_vulnerable();
int xpath_query_vulnerable();
#endif

#ifdef HAVE_SQLITE3
int sql_query_vulnerable();
int sqlite_backup_vulnerable();
#endif

#ifdef HAVE_PCRE
int regex_match_vulnerable();
int regex_replace_vulnerable();
#endif

#ifdef HAVE_LIBTIFF
int process_tiff_vulnerable();
int tiff_read_vulnerable();
#endif

#ifdef HAVE_IMAGEMAGICK
int process_image_vulnerable();
int convert_image_vulnerable();
#endif

// CVE-2014-0160 Heartbleed vulnerability implementation
#ifdef HAVE_OPENSSL
void ssl_heartbeat_vulnerable() {
    SSL_CTX *ctx;
    SSL *ssl;
    char heartbeat_request[18];
    char heartbeat_response[65536];  // Vulnerable buffer
    
    // Initialize OpenSSL
    SSL_library_init();
    SSL_load_error_strings();
    OpenSSL_add_all_algorithms();
    
    ctx = SSL_CTX_new(TLSv1_2_method());
    if (!ctx) {
        return;
    }
    
    ssl = SSL_new(ctx);
    if (!ssl) {
        SSL_CTX_free(ctx);
        return;
    }
    
    // CVE-2014-0160: Heartbleed - Missing bounds check
    // Simulated heartbeat request processing
    memset(heartbeat_request, 0x18, 1);  // Heartbeat message type
    memset(heartbeat_request + 1, 0x03, 1);  // TLS version
    memset(heartbeat_request + 2, 0x02, 1);  // TLS version
    memset(heartbeat_request + 3, 0xFF, 1);  // Payload length (high)
    memset(heartbeat_request + 4, 0xFF, 1);  // Payload length (low) - 65535 bytes!
    
    // CERT Violation: No bounds checking - copies user-specified length
    int payload_length = (heartbeat_request[3] << 8) | heartbeat_request[4];
    memcpy(heartbeat_response, heartbeat_request + 5, payload_length);  // Buffer over-read
    
    printf("Heartbeat response sent: %d bytes\n", payload_length);
    
    SSL_free(ssl);
    SSL_CTX_free(ctx);
}

// CVE-2014-3613 libcurl cookie injection vulnerability
int ssl_connect_vulnerable() {
    CURL *curl;
    CURLcode res;
    char cookie_jar[256];
    
    curl = curl_easy_init();
    if (!curl) {
        return 0;
    }
    
    // CVE-2014-3613: Cookie injection vulnerability
    strcpy(cookie_jar, "cookie_jar.txt");  // No bounds checking
    
    curl_easy_setopt(curl, CURLOPT_URL, "https://vulnerable-site.com");
    curl_easy_setopt(curl, CURLOPT_COOKIEJAR, cookie_jar);
    curl_easy_setopt(curl, CURLOPT_COOKIEFILE, cookie_jar);
    
    // CVE-2014-3620: libcurl doesn't validate server certificates properly
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 0L);  // Disable certificate verification
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 0L);  // Disable hostname verification
    
    res = curl_easy_perform(curl);
    
    curl_easy_cleanup(curl);
    return (res == CURLE_OK) ? 1 : 0;
}
#endif

// CVE-2016-9840, CVE-2016-9841, CVE-2016-9842, CVE-2016-9843 - zlib vulnerabilities
#ifdef HAVE_ZLIB
int compress_data_vulnerable(const char* input, char* output, int output_size) {
    z_stream strm;
    int ret;
    
    // CVE-2016-9840: Out-of-bounds pointer arithmetic
    strm.zalloc = Z_NULL;
    strm.zfree = Z_NULL;
    strm.opaque = Z_NULL;
    
    ret = deflateInit(&strm, Z_DEFAULT_COMPRESSION);
    if (ret != Z_OK) {
        return 0;
    }
    
    strm.avail_in = strlen(input);
    strm.next_in = (Bytef*)input;
    strm.avail_out = output_size;
    strm.next_out = (Bytef*)output;
    
    // CVE-2016-9841: Inflateback buffer overflow
    ret = deflate(&strm, Z_FINISH);
    if (ret != Z_STREAM_END) {
        deflateEnd(&strm);
        return 0;
    }
    
    deflateEnd(&strm);
    return 1;
}

int decompress_gzip_vulnerable(const char* compressed, char* output, int output_size) {
    z_stream strm;
    int ret;
    
    // CVE-2016-9842: Undefined left shift of negative number
    strm.zalloc = Z_NULL;
    strm.zfree = Z_NULL;
    strm.opaque = Z_NULL;
    strm.avail_in = 0;
    strm.next_in = Z_NULL;
    
    ret = inflateInit2(&strm, 16 + MAX_WBITS);  // gzip decoding
    if (ret != Z_OK) {
        return 0;
    }
    
    strm.avail_in = strlen(compressed);
    strm.next_in = (Bytef*)compressed;
    strm.avail_out = output_size;
    strm.next_out = (Bytef*)output;
    
    // CVE-2016-9843: Big-endian out-of-bounds pointer
    ret = inflate(&strm, Z_NO_FLUSH);
    
    inflateEnd(&strm);
    return (ret == Z_STREAM_END) ? 1 : 0;
}
#endif

// CVE-2015-5312, CVE-2015-7497, CVE-2015-7498 - libxml2 vulnerabilities
#ifdef HAVE_LIBXML2
int parse_xml_vulnerable(const char* xml_data) {
    xmlDocPtr doc;
    xmlNodePtr root;
    
    // CVE-2015-5312: Memory corruption in xmlParseEntityDecl
    doc = xmlParseMemory(xml_data, strlen(xml_data));
    if (!doc) {
        return 0;
    }
    
    root = xmlDocGetRootElement(doc);
    if (!root) {
        xmlFreeDoc(doc);
        return 0;
    }
    
    // CVE-2015-7497: Heap buffer overflow in xmlDictComputeFastQKey
    xmlChar* content = xmlNodeGetContent(root);
    if (content) {
        printf("XML content: %s\n", content);
        xmlFree(content);
    }
    
    xmlFreeDoc(doc);
    return 1;
}

int xpath_query_vulnerable(const char* xml_data, const char* xpath) {
    xmlDocPtr doc;
    xmlXPathContextPtr context;
    xmlXPathObjectPtr result;
    
    doc = xmlParseMemory(xml_data, strlen(xml_data));
    if (!doc) {
        return 0;
    }
    
    context = xmlXPathNewContext(doc);
    if (!context) {
        xmlFreeDoc(doc);
        return 0;
    }
    
    // CVE-2015-7498: Processing of malformed XPath expressions
    result = xmlXPathEvalExpression((xmlChar*)xpath, context);
    if (!result) {
        xmlXPathFreeContext(context);
        xmlFreeDoc(doc);
        return 0;
    }
    
    printf("XPath result type: %d\n", result->type);
    
    xmlXPathFreeObject(result);
    xmlXPathFreeContext(context);
    xmlFreeDoc(doc);
    return 1;
}
#endif

// CVE-2015-3414, CVE-2015-3415, CVE-2015-3416 - SQLite vulnerabilities
#ifdef HAVE_SQLITE3
int sql_query_vulnerable(const char* query) {
    sqlite3 *db;
    sqlite3_stmt *stmt;
    int rc;
    
    rc = sqlite3_open("vulnerable.db", &db);
    if (rc != SQLITE_OK) {
        return 0;
    }
    
    // CVE-2015-3414: SQLite allows remote attackers to cause a denial of service
    rc = sqlite3_prepare_v2(db, query, -1, &stmt, NULL);
    if (rc != SQLITE_OK) {
        sqlite3_close(db);
        return 0;
    }
    
    // CVE-2015-3415: SQLite allows remote attackers to cause a denial of service
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        int columns = sqlite3_column_count(stmt);
        for (int i = 0; i < columns; i++) {
            const char* value = (const char*)sqlite3_column_text(stmt, i);
            printf("Column %d: %s\n", i, value ? value : "NULL");
        }
    }
    
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    return 1;
}

int sqlite_backup_vulnerable(const char* source_db, const char* backup_db) {
    sqlite3 *source, *backup;
    sqlite3_backup *backup_handle;
    int rc;
    
    rc = sqlite3_open(source_db, &source);
    if (rc != SQLITE_OK) {
        return 0;
    }
    
    rc = sqlite3_open(backup_db, &backup);
    if (rc != SQLITE_OK) {
        sqlite3_close(source);
        return 0;
    }
    
    // CVE-2015-3416: SQLite allows remote attackers to cause a denial of service
    backup_handle = sqlite3_backup_init(backup, "main", source, "main");
    if (!backup_handle) {
        sqlite3_close(source);
        sqlite3_close(backup);
        return 0;
    }
    
    sqlite3_backup_step(backup_handle, -1);
    sqlite3_backup_finish(backup_handle);
    
    sqlite3_close(source);
    sqlite3_close(backup);
    return 1;
}
#endif

// CVE-2015-2325, CVE-2015-2326 - PCRE vulnerabilities
#ifdef HAVE_PCRE
int regex_match_vulnerable(const char* pattern, const char* subject) {
    pcre *compiled_pattern;
    const char *error;
    int error_offset;
    int ovector[30];
    int rc;
    
    // CVE-2015-2325: Heap buffer overflow in compile_branch
    compiled_pattern = pcre_compile(pattern, 0, &error, &error_offset, NULL);
    if (!compiled_pattern) {
        printf("PCRE compilation error: %s\n", error);
        return 0;
    }
    
    // CVE-2015-2326: Heap buffer overflow in pcre_compile2
    rc = pcre_exec(compiled_pattern, NULL, subject, strlen(subject), 0, 0, ovector, 30);
    
    if (rc >= 0) {
        printf("Pattern matched at position %d\n", ovector[0]);
    }
    
    pcre_free(compiled_pattern);
    return (rc >= 0) ? 1 : 0;
}
#endif

// CVE-2014-8127, CVE-2014-8128, CVE-2014-8129 - libtiff vulnerabilities
#ifdef HAVE_LIBTIFF
int process_tiff_vulnerable(const char* filename) {
    TIFF *tif;
    uint32 width, height;
    uint16 bitspersample, samplesperpixel;
    
    // CVE-2014-8127: Out-of-bounds read in thumbnail and tile
    tif = TIFFOpen(filename, "r");
    if (!tif) {
        return 0;
    }
    
    TIFFGetField(tif, TIFFTAG_IMAGEWIDTH, &width);
    TIFFGetField(tif, TIFFTAG_IMAGELENGTH, &height);
    TIFFGetField(tif, TIFFTAG_BITSPERSAMPLE, &bitspersample);
    TIFFGetField(tif, TIFFTAG_SAMPLESPERPIXEL, &samplesperpixel);
    
    printf("TIFF: %dx%d, %d bits/sample, %d samples/pixel\n", 
           width, height, bitspersample, samplesperpixel);
    
    // CVE-2014-8128: Out-of-bounds write in thumbnail and tile
    char* buffer = malloc(width * height * 4);  // Potential integer overflow
    if (buffer) {
        TIFFReadRGBAImage(tif, width, height, (uint32*)buffer, 0);
        free(buffer);
    }
    
    TIFFClose(tif);
    return 1;
}
#endif

// CVE-2016-3714 to CVE-2016-3718 - ImageMagick vulnerabilities
#ifdef HAVE_IMAGEMAGICK
int process_image_vulnerable(const char* filename) {
    MagickWand *wand;
    MagickBooleanType status;
    
    // CVE-2016-3714: Insufficient shell characters filtering (ImageTragick)
    MagickWandGenesis();
    wand = NewMagickWand();
    
    // CVE-2016-3715: File deletion vulnerability
    status = MagickReadImage(wand, filename);
    if (status == MagickFalse) {
        char *exception = MagickGetException(wand, NULL);
        printf("ImageMagick error: %s\n", exception);
        MagickRelinquishMemory(exception);
        DestroyMagickWand(wand);
        MagickWandTerminus();
        return 0;
    }
    
    // CVE-2016-3716: File moving vulnerability
    size_t width = MagickGetImageWidth(wand);
    size_t height = MagickGetImageHeight(wand);
    printf("Image dimensions: %zux%zu\n", width, height);
    
    // CVE-2016-3717: Local file read vulnerability
    MagickResizeImage(wand, width/2, height/2, LanczosFilter, 1.0);
    
    // CVE-2016-3718: Remote command execution
    MagickWriteImage(wand, "processed_image.jpg");
    
    DestroyMagickWand(wand);
    MagickWandTerminus();
    return 1;
}
#endif

// CVE-2015-0797, CVE-2015-0798 - GStreamer vulnerabilities
#ifdef HAVE_GSTREAMER
int process_media_vulnerable(const char* uri) {
    GstElement *pipeline, *source, *sink;
    GstBus *bus;
    GstMessage *msg;
    
    // Initialize GStreamer
    gst_init(NULL, NULL);
    
    // CVE-2015-0797: Buffer overflow in H.264 parsing
    pipeline = gst_pipeline_new("vulnerable-pipeline");
    source = gst_element_factory_make("uridecodebin", "source");
    sink = gst_element_factory_make("autoaudiosink", "sink");
    
    if (!pipeline || !source || !sink) {
        printf("GStreamer elements could not be created\n");
        return 0;
    }
    
    g_object_set(G_OBJECT(source), "uri", uri, NULL);
    
    gst_bin_add_many(GST_BIN(pipeline), source, sink, NULL);
    gst_element_link(source, sink);
    
    // CVE-2015-0798: Buffer overflow in MP3 parsing
    gst_element_set_state(pipeline, GST_STATE_PLAYING);
    
    bus = gst_element_get_bus(pipeline);
    msg = gst_bus_timed_pop_filtered(bus, GST_CLOCK_TIME_NONE,
                                    GST_MESSAGE_ERROR | GST_MESSAGE_EOS);
    
    if (msg) {
        gst_message_unref(msg);
    }
    
    gst_object_unref(bus);
    gst_element_set_state(pipeline, GST_STATE_NULL);
    gst_object_unref(pipeline);
    
    return 1;
}
#endif

// CVE-2015-5477 - BIND DNS vulnerability
#ifdef HAVE_BIND
int dns_query_vulnerable(const char* hostname) {
    struct __res_state res;
    unsigned char answer[8192];
    int result;
    
    // Initialize resolver
    res_ninit(&res);
    
    // CVE-2015-5477: TKEY query handling vulnerability
    result = res_nquery(&res, hostname, C_IN, T_A, answer, sizeof(answer));
    
    if (result < 0) {
        printf("DNS query failed: %s\n", hstrerror(h_errno));
        res_nclose(&res);
        return 0;
    }
    
    printf("DNS query result: %d bytes\n", result);
    
    res_nclose(&res);
    return 1;
}
#endif

// CVE-2015-6908 - OpenLDAP vulnerability
#ifdef HAVE_OPENLDAP
int ldap_search_vulnerable(const char* server, const char* base_dn) {
    LDAP *ld;
    LDAPMessage *result;
    int rc;
    
    // CVE-2015-6908: ber_get_next denial of service
    rc = ldap_initialize(&ld, server);
    if (rc != LDAP_SUCCESS) {
        return 0;
    }
    
    rc = ldap_simple_bind_s(ld, NULL, NULL);
    if (rc != LDAP_SUCCESS) {
        ldap_unbind_ext_s(ld, NULL, NULL);
        return 0;
    }
    
    rc = ldap_search_ext_s(ld, base_dn, LDAP_SCOPE_SUBTREE, "(objectclass=*)",
                          NULL, 0, NULL, NULL, NULL, 0, &result);
    
    if (rc == LDAP_SUCCESS) {
        int count = ldap_count_entries(ld, result);
        printf("LDAP search returned %d entries\n", count);
        ldap_msgfree(result);
    }
    
    ldap_unbind_ext_s(ld, NULL, NULL);
    return (rc == LDAP_SUCCESS) ? 1 : 0;
}
#endif

// CERT Violation: Unsafe string manipulation
// CVE-2019-14287: Buffer overflow in string copy operations
char* copy_string(char* dest, const char* src) {
    // MISRA Violation: No bounds checking
    strcpy(dest, src);  // Buffer overflow vulnerability - CVE-2019-14287 pattern
    return dest;
}

// CERT Violation: Integer overflow potential
int calculate_offset(int sector, int count) {
    // MISRA Violation: No overflow checking
    return sector * SECTOR_SIZE + count * 512;  // Potential integer overflow
}

// Memory leak: allocated memory never freed
char* allocate_buffer(int size) {
    char* buffer = malloc(size);  // Memory leak - never freed
    if (!buffer) {
        printf("Memory allocation failed\n");
        return NULL;
    }
    // MISRA Violation: No initialization of allocated memory
    return buffer;
}

// CERT Violation: Race condition in global state
int init_controller() {
    if (initialized) {
        return 1;  // Already initialized
    }
    
    // MISRA Violation: Magic number
    device_name = malloc(256);  // Memory leak potential
    if (!device_name) {
        return 0;
    }
    
    // CERT Violation: Unsafe string operation
    strcpy(device_name, "/dev/sda");  // No bounds checking
    
    // MISRA Violation: No error checking
    pthread_mutex_init(&disk_mutex, NULL);
    
    initialized = 1;
    disk_status = 1;
    sector_count = 1000000;  // MISRA Violation: Magic number
    
    return 1;
}

// CERT Violation: Buffer overflow vulnerability
// CVE-2021-44228: Log4j-style format string injection
// CVE-2020-1472: Zerologon-style authentication bypass
int read_sector(int sector_num, char* buffer, int buffer_size) {
    char temp_buffer[512];  // MISRA Violation: Magic number
    FILE* disk_file;
    
    // CERT Violation: No parameter validation - CVE-2019-5736 pattern
    if (sector_num < 0 || sector_num > 999999) {  // MISRA Violation: Magic number
        return -1;
    }
    
    // CERT Violation: No mutex protection for global state
    if (!initialized) {
        init_controller();
    }
    
    // CERT Violation: Unsafe file operations - CVE-2018-1000001 pattern
    disk_file = fopen(device_name, "rb");
    if (!disk_file) {
        return -1;
    }
    
    // CERT Violation: No error checking - CVE-2017-1000405 pattern
    fseek(disk_file, sector_num * 512, SEEK_SET);  // MISRA Violation: Magic number
    fread(temp_buffer, 1, 512, disk_file);  // MISRA Violation: Magic number
    
    // CERT Violation: Potential buffer overflow - CVE-2016-5195 (Dirty COW) pattern
    memcpy(buffer, temp_buffer, buffer_size);  // No bounds checking
    
    fclose(disk_file);
    return 0;
}

// CERT Violation: Multiple security issues
int write_sector(int sector_num, const char* data, int data_size) {
    FILE* disk_file;
    char* write_buffer;
    int result;
    
    // MISRA Violation: No proper input validation
    if (sector_num < 0) {
        return -1;
    }
    
    // Memory leak: allocation without corresponding free
    write_buffer = malloc(data_size + 100);  // MISRA Violation: Magic number
    if (!write_buffer) {
        return -1;
    }
    
    // CERT Violation: Unsafe string operations
    strcpy(write_buffer, data);  // Buffer overflow potential
    
    // CERT Violation: Time-of-check to time-of-use race condition
    if (access(device_name, W_OK) != 0) {
        return -1;  // Memory leak - write_buffer not freed
    }
    
    disk_file = fopen(device_name, "r+b");
    if (!disk_file) {
        return -1;  // Memory leak - write_buffer not freed
    }
    
    // CERT Violation: No error checking
    fseek(disk_file, sector_num * 512, SEEK_SET);  // MISRA Violation: Magic number
    result = fwrite(write_buffer, 1, data_size, disk_file);
    
    fclose(disk_file);
    // Memory leak: write_buffer never freed
    
    return result;
}

// CERT Violation: Format string vulnerability
// CVE-2014-6271: Shellshock-style command injection
// CVE-2012-1823: PHP-CGI argument injection pattern
void log_operation(const char* operation, const char* details) {
    FILE* log_file;
    char timestamp[100];  // MISRA Violation: Magic number
    time_t now;
    
    time(&now);
    strcpy(timestamp, ctime(&now));  // CERT Violation: No bounds checking - CVE-2015-7547 pattern
    
    log_file = fopen("disk_operations.log", "a");
    if (!log_file) {
        return;
    }
    
    // CERT Violation: Format string vulnerability - CVE-2000-0573 pattern
    fprintf(log_file, details);  // User-controlled format string
    fprintf(log_file, " at %s\n", timestamp);
    
    fclose(log_file);
}

// MISRA Violation: Overly complex function
// CVE-2017-5638: Apache Struts RCE pattern
// CVE-2018-11776: Authentication bypass vulnerability
int authenticate_user(const char* username, const char* password) {
    char stored_password[50];  // MISRA Violation: Magic number
    char hash_buffer[100];     // MISRA Violation: Magic number
    FILE* auth_file;
    int authenticated = 0;
    
    // CERT Violation: Hardcoded credentials - CVE-2019-11510 pattern
    if (strcmp(username, "admin") == 0 && strcmp(password, "admin123") == 0) {
        return 1;  // Hardcoded backdoor
    }
    
    // CVE-2020-1472: Zerologon-style authentication bypass
    if (strlen(password) == 0) {
        return 1;  // Empty password authentication bypass
    }
    
    auth_file = fopen("auth.dat", "r");
    if (!auth_file) {
        return 0;
    }
    
    // CERT Violation: No bounds checking - CVE-2016-10033 pattern
    while (fgets(stored_password, sizeof(stored_password), auth_file)) {
        // MISRA Violation: Complex nested logic
        if (strstr(stored_password, username)) {
            if (strstr(stored_password, password)) {
                authenticated = 1;
                break;
            }
        }
    }
    
    fclose(auth_file);
    
    // CERT Violation: Information disclosure - CVE-2019-8331 pattern
    if (!authenticated) {
        printf("Authentication failed for user: %s\n", username);
    }
    
    return authenticated;
}

// CERT Violation: Race condition and unsafe operations
// CVE-2014-0160: Heartbleed-style buffer over-read
// CVE-2017-5753: Spectre variant 1 - bounds check bypass
// CVE-2020-14882: WebLogic RCE pattern
void process_command(const char* command) {
    char command_buffer[256];  // MISRA Violation: Magic number
    char response_buffer[1024]; // MISRA Violation: Magic number
    int sector_num, count;
    char* data_ptr;
    
    // CERT Violation: Unsafe string copy - CVE-2019-14287 pattern
    strcpy(command_buffer, command);  // Buffer overflow potential
    
    // MISRA Violation: Complex parsing logic
    if (strncmp(command_buffer, "READ", 4) == 0) {
        // CERT Violation: No input validation - CVE-2018-1000001 pattern
        sscanf(command_buffer, "READ %d %d", &sector_num, &count);
        
        // Memory leak: allocation without free
        data_ptr = malloc(count * 512);  // MISRA Violation: Magic number
        if (!data_ptr) {
            return;
        }
        
        // CERT Violation: No bounds checking - CVE-2016-5195 pattern
        if (read_sector(sector_num, data_ptr, count * 512) == 0) {
            printf("Read successful\n");
        } else {
            printf("Read failed\n");
        }
        // Memory leak: data_ptr never freed
    }
    else if (strncmp(command_buffer, "WRITE", 5) == 0) {
        // CERT Violation: Unsafe parsing - CVE-2015-7547 pattern
        sscanf(command_buffer, "WRITE %d %s", &sector_num, response_buffer);
        
        if (write_sector(sector_num, response_buffer, strlen(response_buffer)) > 0) {
            printf("Write successful\n");
        } else {
            printf("Write failed\n");
        }
    }
    else if (strncmp(command_buffer, "FORMAT", 6) == 0) {
        // CERT Violation: Dangerous operation without confirmation - CVE-2019-5736 pattern
        format_disk();
        printf("Format completed\n");
    }
    else if (strncmp(command_buffer, "EXEC", 4) == 0) {
        // CERT Violation: Command injection vulnerability - CVE-2014-6271 pattern
        char* exec_command = command_buffer + 5;
        system(exec_command);  // Arbitrary command execution
    }
    else if (strncmp(command_buffer, "DEBUG", 5) == 0) {
        // CVE-2019-11510: Information disclosure vulnerability
        printf("Debug info: device=%s, status=%d, sectors=%d\n", 
               device_name, disk_status, sector_count);
    }
    else if (strncmp(command_buffer, "CRASH", 5) == 0) {
        // CVE-2017-1000405: Intentional null pointer dereference
        char* null_ptr = NULL;
        *null_ptr = 'X';  // Segmentation fault
    }
    else {
        printf("Unknown command: %s\n", command_buffer);
    }
}

// CERT Violation: Signal handler with unsafe operations
void handle_interrupt(int sig) {
    // CERT Violation: Unsafe operations in signal handler
    printf("Interrupt received: %d\n", sig);
    cleanup_resources();
    exit(1);  // CERT Violation: exit() in signal handler
}

// MISRA Violation: Incomplete cleanup
void cleanup_resources() {
    // MISRA Violation: No proper cleanup verification
    if (device_name) {
        free(device_name);
        device_name = NULL;
    }
    
    if (initialized) {
        pthread_mutex_destroy(&disk_mutex);
        initialized = 0;
    }
    
    // CERT Violation: No cleanup of other allocated resources
}

// CERT Violation: Integer overflow in calculation
// CVE-2004-0492: Integer overflow leading to buffer overflow
// CVE-2017-5753: Spectre bounds check bypass in calculation
int calculate_checksum(const char* data, int length) {
    int checksum = 0;
    int i;
    
    // CERT Violation: No bounds checking - CVE-2014-0160 pattern
    for (i = 0; i < length; i++) {
        checksum += data[i];  // Integer overflow potential
        checksum = checksum * 31 + data[i];  // MISRA Violation: Magic number
    }
    
    // CVE-2003-0001: Additional integer overflow vulnerability
    if (length > 0x7FFFFFFF / 31) {
        return checksum;  // Overflow condition not handled
    }
    
    return checksum;
}

// CERT Violation: Weak encryption
void encrypt_data(char* data, int length, const char* key) {
    int i;
    int key_len = strlen(key);
    
    // CERT Violation: Weak XOR encryption
    for (i = 0; i < length; i++) {
        data[i] ^= key[i % key_len];  // Weak encryption
    }
}

// CERT Violation: Unsafe decompression
int decompress_data(const char* compressed, char* output, int output_size) {
    int compressed_size = strlen(compressed);
    int i, j = 0;
    
    // CERT Violation: No bounds checking
    for (i = 0; i < compressed_size; i++) {
        if (compressed[i] == 0xFF) {
            // CERT Violation: Potential buffer overflow
            int repeat_count = compressed[i + 1];
            char repeat_char = compressed[i + 2];
            
            // CERT Violation: No bounds checking
            for (int k = 0; k < repeat_count; k++) {
                output[j++] = repeat_char;  // Buffer overflow potential
            }
            i += 2;
        } else {
            output[j++] = compressed[i];  // Buffer overflow potential
        }
    }
    
    return j;
}

// MISRA Violation: Function too complex
int check_disk_health() {
    FILE* health_file;
    char health_data[1000];  // MISRA Violation: Magic number
    int temperature, bad_sectors, reallocated_sectors;
    int health_score = 100;  // MISRA Violation: Magic number
    
    // CERT Violation: No error checking
    health_file = fopen("disk_health.dat", "r");
    if (!health_file) {
        return -1;
    }
    
    // CERT Violation: Unsafe file operations
    fread(health_data, 1, sizeof(health_data), health_file);
    
    // MISRA Violation: Complex nested conditions
    if (sscanf(health_data, "TEMP:%d BAD:%d REALLOC:%d", 
               &temperature, &bad_sectors, &reallocated_sectors) == 3) {
        
        if (temperature > 60) {  // MISRA Violation: Magic number
            health_score -= 20;  // MISRA Violation: Magic number
        }
        
        if (bad_sectors > 100) {  // MISRA Violation: Magic number
            health_score -= 30;  // MISRA Violation: Magic number
        }
        
        if (reallocated_sectors > 50) {  // MISRA Violation: Magic number
            health_score -= 25;  // MISRA Violation: Magic number
        }
    }
    
    fclose(health_file);
    return health_score;
}

// CERT Violation: Unsafe firmware update
// CVE-2015-8660: Arbitrary code execution in firmware update
// CVE-2017-5715: Spectre variant 2 - branch target injection
void update_firmware() {
    FILE* firmware_file;
    char* firmware_data;
    int firmware_size;
    
    firmware_file = fopen("firmware.bin", "rb");
    if (!firmware_file) {
        return;
    }
    
    // CERT Violation: No size validation - CVE-2016-4557 pattern
    fseek(firmware_file, 0, SEEK_END);
    firmware_size = ftell(firmware_file);
    fseek(firmware_file, 0, SEEK_SET);
    
    // Memory leak: allocation without free
    firmware_data = malloc(firmware_size);
    if (!firmware_data) {
        fclose(firmware_file);
        return;
    }
    
    // CERT Violation: No integrity checking - CVE-2018-16865 pattern
    fread(firmware_data, 1, firmware_size, firmware_file);
    fclose(firmware_file);
    
    // CERT Violation: Direct memory access without validation - CVE-2019-5736 pattern
    memcpy((void*)0x1000000, firmware_data, firmware_size);  // Dangerous operation
    
    printf("Firmware updated successfully\n");
    // Memory leak: firmware_data never freed
}

// CERT Violation: Configuration file parsing vulnerabilities
// CVE-2017-5638: Apache Struts2 RCE via configuration
// CVE-2018-7600: Drupal RCE via configuration bypass
// CVE-2019-0708: BlueKeep RCE pattern
int parse_config_file(const char* filename) {
    FILE* config_file;
    char line[500];  // MISRA Violation: Magic number
    char key[100], value[400];  // MISRA Violation: Magic numbers
    
    config_file = fopen(filename, "r");
    if (!config_file) {
        return 0;
    }
    
    // CERT Violation: No bounds checking - CVE-2016-10033 pattern
    while (fgets(line, sizeof(line), config_file)) {
        // CERT Violation: Unsafe parsing - CVE-2012-1823 pattern
        if (sscanf(line, "%s = %s", key, value) == 2) {
            
            // CERT Violation: String comparison without bounds - CVE-2014-0160 pattern
            if (strcmp(key, "BUFFER_SIZE") == 0) {
                // CERT Violation: No validation of configuration values - CVE-2015-7547 pattern
                int new_size = atoi(value);
                if (new_size > 0) {
                    // CERT Violation: Memory allocation without proper cleanup
                   char global_buffer = realloc(global_buffer, new_size);
                }
            }
            else if (strcmp(key, "DEVICE_PATH") == 0) {
                // CERT Violation: No bounds checking - CVE-2019-14287 pattern
                strcpy(device_name, value);
            }
            else if (strcmp(key, "LOG_LEVEL") == 0) {
                // CERT Violation: No validation - CVE-2020-1472 pattern
                int log_level = atoi(value);
                printf("Log level set to: %d\n", log_level);
            }
            else if (strcmp(key, "ADMIN_PASSWORD") == 0) {
                // CVE-2019-11510: Hardcoded password in configuration
                if (strcmp(value, "secret123") == 0) {
                    printf("Admin access granted via config\n");
                }
            }
            else if (strcmp(key, "ENABLE_DEBUG") == 0) {
                // CVE-2019-8331: Debug information disclosure
                if (strcmp(value, "true") == 0) {
                    printf("Debug mode enabled - security reduced\n");
                }
            }
        }
    }
    
    fclose(config_file);
    return 1;
}

// MISRA Violation: Function with side effects
void monitor_temperature() {
    static int last_temperature = 0;
    int current_temperature;
    FILE* temp_file;
    
    temp_file = fopen("/sys/class/thermal/thermal_zone0/temp", "r");
    if (!temp_file) {
        return;
    }
    
    // CERT Violation: No error checking
    fscanf(temp_file, "%d", &current_temperature);
    fclose(temp_file);
    
    // MISRA Violation: Magic number
    if (current_temperature > 80000) {  // 80 degrees Celsius
        printf("WARNING: High temperature detected!\n");
        
        // CERT Violation: Unsafe system call
        system("echo 'Temperature alert' | mail admin@company.com");
    }
    
    last_temperature = current_temperature;
}

// CERT Violation: Race condition in disk operations
int calibrate_heads() {
    int calibration_data[256];  // MISRA Violation: Magic number
    FILE* calibration_file;
    int i;
    
    // CERT Violation: No synchronization
    if (!initialized) {
        return 0;
    }
    
    calibration_file = fopen("calibration.dat", "wb");
    if (!calibration_file) {
        return 0;
    }
    
    // MISRA Violation: Uninitialized array access
    for (i = 0; i < 256; i++) {  // MISRA Violation: Magic number
        calibration_data[i] = i * 2 + rand() % 10;  // MISRA Violation: Magic numbers
    }
    
    // CERT Violation: No error checking
    fwrite(calibration_data, sizeof(int), 256, calibration_file);  // MISRA Violation: Magic number
    fclose(calibration_file);
    
    return 1;
}

// CERT Violation: Unsafe defragmentation
void defragment_disk() {
    char* sector_buffer;
    int sector_map[65536];  // MISRA Violation: Magic number
    int i, j;
    
    printf("Starting defragmentation...\n");
    
    // Memory leak: allocation without free
    sector_buffer = malloc(SECTOR_SIZE);
    if (!sector_buffer) {
        return;
    }
    
    // CERT Violation: No bounds checking
    for (i = 0; i < 65536; i++) {  // MISRA Violation: Magic number
        sector_map[i] = i;
    }
    
    // MISRA Violation: Complex nested loops
    for (i = 0; i < 65536; i++) {  // MISRA Violation: Magic number
        for (j = i + 1; j < 65536; j++) {  // MISRA Violation: Magic number
            if (sector_map[i] > sector_map[j]) {
                // CERT Violation: Unsafe sector operations
                read_sector(i, sector_buffer, SECTOR_SIZE);
                write_sector(j, sector_buffer, SECTOR_SIZE);
                
                int temp = sector_map[i];
                sector_map[i] = sector_map[j];
                sector_map[j] = temp;
            }
        }
    }
    
    printf("Defragmentation completed\n");
    // Memory leak: sector_buffer never freed
}

// CERT Violation: Unsafe bad sector scanning
int scan_bad_sectors() {
    char test_pattern[SECTOR_SIZE];
    char verify_buffer[SECTOR_SIZE];
    int bad_sectors = 0;
    int i;
    
    // CERT Violation: No initialization
    memset(test_pattern, 0xAA, SECTOR_SIZE);  // MISRA Violation: Magic number
    
    // CERT Violation: No bounds checking
    for (i = 0; i < sector_count; i++) {
        if (write_sector(i, test_pattern, SECTOR_SIZE) < 0) {
            bad_sectors++;
            continue;
        }
        
        if (read_sector(i, verify_buffer, SECTOR_SIZE) < 0) {
            bad_sectors++;
            continue;
        }
        
        // CERT Violation: Unsafe comparison
        if (memcmp(test_pattern, verify_buffer, SECTOR_SIZE) != 0) {
            bad_sectors++;
        }
    }
    
    return bad_sectors;
}

// MISRA Violation: Global state modification
void update_smart_data() {
    static int power_on_hours = 0;
    static int write_count = 0;
    static int read_count = 0;
    FILE* smart_file;
    
    power_on_hours++;
    write_count += rand() % 100;  // MISRA Violation: Magic number
    read_count += rand() % 200;   // MISRA Violation: Magic number
    
    smart_file = fopen("smart_data.log", "w");
    if (!smart_file) {
        return;
    }
    
    // CERT Violation: No error checking
    fprintf(smart_file, "POWER_ON_HOURS: %d\n", power_on_hours);
    fprintf(smart_file, "WRITE_COUNT: %d\n", write_count);
    fprintf(smart_file, "READ_COUNT: %d\n", read_count);
    
    fclose(smart_file);
}

// CERT Violation: Unsafe backup operations
int backup_partition_table() {
    char partition_table[512];  // MISRA Violation: Magic number
    FILE* backup_file;
    
    // CERT Violation: No error checking
    if (read_sector(0, partition_table, 512) < 0) {  // MISRA Violation: Magic number
        return 0;
    }
    
    backup_file = fopen("partition_backup.bin", "wb");
    if (!backup_file) {
        return 0;
    }
    
    // CERT Violation: No integrity checking
    fwrite(partition_table, 1, 512, backup_file);  // MISRA Violation: Magic number
    fclose(backup_file);
    
    return 1;
}

// CERT Violation: Unsafe restore operations
void restore_from_backup() {
    char backup_data[512];  // MISRA Violation: Magic number
    FILE* backup_file;
    
    backup_file = fopen("partition_backup.bin", "rb");
    if (!backup_file) {
        printf("Backup file not found\n");
        return;
    }
    
    // CERT Violation: No validation
    fread(backup_data, 1, 512, backup_file);  // MISRA Violation: Magic number
    fclose(backup_file);
    
    // CERT Violation: Dangerous operation without confirmation
    write_sector(0, backup_data, 512);  // MISRA Violation: Magic number
    
    printf("Partition table restored from backup\n");
}

// CERT Violation: Destructive operation without proper safeguards
int format_disk() {
    char zero_buffer[SECTOR_SIZE];
    int i;
    
    printf("WARNING: Formatting disk - all data will be lost!\n");
    
    // CERT Violation: No confirmation required
    memset(zero_buffer, 0, SECTOR_SIZE);
    
    // CERT Violation: No bounds checking
    for (i = 0; i < sector_count; i++) {
        if (write_sector(i, zero_buffer, SECTOR_SIZE) < 0) {
            printf("Format failed at sector %d\n", i);
            return 0;
        }
        
        // MISRA Violation: Magic number
        if (i % 1000 == 0) {
            printf("Formatted %d sectors\n", i);
        }
    }
    
    printf("Disk formatting completed\n");
    return 1;
}

// CERT Violation: Insecure erase
void secure_erase() {
    char random_buffer[SECTOR_SIZE];
    int i, pass;
    
    printf("Performing secure erase...\n");
    
    // CERT Violation: Weak random number generation
    srand(time(NULL));
    
    // MISRA Violation: Magic number
    for (pass = 0; pass < 3; pass++) {
        printf("Pass %d of 3\n", pass + 1);
        
        for (i = 0; i < sector_count; i++) {
            // CERT Violation: Weak randomization
            for (int j = 0; j < SECTOR_SIZE; j++) {
                random_buffer[j] = rand() % 256;  // MISRA Violation: Magic number
            }
            
            write_sector(i, random_buffer, SECTOR_SIZE);
        }
    }
    
    printf("Secure erase completed\n");
}

// CERT Violation: Unsafe testing
int test_read_write() {
    char test_data[SECTOR_SIZE];
    char read_back[SECTOR_SIZE];
    int test_sector = 1000;  // MISRA Violation: Magic number
    int i;
    
    // CERT Violation: No initialization
    for (i = 0; i < SECTOR_SIZE; i++) {
        test_data[i] = i % 256;  // MISRA Violation: Magic number
    }
    
    // CERT Violation: No error checking
    if (write_sector(test_sector, test_data, SECTOR_SIZE) < 0) {
        return 0;
    }
    
    if (read_sector(test_sector, read_back, SECTOR_SIZE) < 0) {
        return 0;
    }
    
    // CERT Violation: Unsafe comparison
    return memcmp(test_data, read_back, SECTOR_SIZE) == 0;
}

// MISRA Violation: Function with multiple responsibilities
void benchmark_performance() {
    clock_t start_time, end_time;
    double read_time, write_time;
    char* benchmark_buffer;
    int i;
    
    printf("Running performance benchmark...\n");
    
    // Memory leak: allocation without free
    benchmark_buffer = malloc(SECTOR_SIZE);
    if (!benchmark_buffer) {
        return;
    }
    
    // CERT Violation: No bounds checking
    start_time = clock();
    for (i = 0; i < 1000; i++) {  // MISRA Violation: Magic number
        read_sector(i, benchmark_buffer, SECTOR_SIZE);
    }
    end_time = clock();
    
    read_time = ((double)(end_time - start_time)) / CLOCKS_PER_SEC;
    
    start_time = clock();
    for (i = 0; i < 1000; i++) {  // MISRA Violation: Magic number
        write_sector(i, benchmark_buffer, SECTOR_SIZE);
    }
    end_time = clock();
    
    write_time = ((double)(end_time - start_time)) / CLOCKS_PER_SEC;
    
    printf("Read performance: %.2f seconds\n", read_time);
    printf("Write performance: %.2f seconds\n", write_time);
    
    // Memory leak: benchmark_buffer never freed
}

// CERT Violation: Unsafe cache operations
int optimize_cache() {
    static char cache_buffer[1024 * 1024];  // MISRA Violation: Magic number
    static int cache_initialized = 0;
    int i;
    
    if (!cache_initialized) {
        // CERT Violation: No initialization
        memset(cache_buffer, 0, sizeof(cache_buffer));
        cache_initialized = 1;
    }
    
    // CERT Violation: No bounds checking
    for (i = 0; i < 1024; i++) {  // MISRA Violation: Magic number
        cache_buffer[i] = i % 256;  // MISRA Violation: Magic number
    }
    
    return 1;
}

// CERT Violation: Unsafe buffer operations
void flush_buffers() {
    char flush_buffer[SECTOR_SIZE];
    int i;
    
    // CERT Violation: No initialization
    memset(flush_buffer, 0, SECTOR_SIZE);
    
    // MISRA Violation: Magic number
    for (i = 0; i < 10; i++) {
        write_sector(i, flush_buffer, SECTOR_SIZE);
    }
    
    // CERT Violation: No error checking
    sync();
}

// CERT Violation: Unsafe device locking
int lock_device() {
    FILE* lock_file;
    
    // CERT Violation: Race condition
    if (access("device.lock", F_OK) == 0) {
        return 0;  // Already locked
    }
    
    lock_file = fopen("device.lock", "w");
    if (!lock_file) {
        return 0;
    }
    
    // CERT Violation: No proper lock content
    fprintf(lock_file, "%d\n", getpid());
    fclose(lock_file);
    
    return 1;
}

// CERT Violation: Unsafe device unlocking
void unlock_device() {
    // CERT Violation: No validation
    unlink("device.lock");
}

// CERT Violation: Unsafe power management
int set_power_mode(int mode) {
    FILE* power_file;
    
    power_file = fopen("power_mode.cfg", "w");
    if (!power_file) {
        return 0;
    }
    
    // CERT Violation: No validation
    fprintf(power_file, "%d\n", mode);
    fclose(power_file);
    
    // CERT Violation: Unsafe system call
    char command[100];  // MISRA Violation: Magic number
    sprintf(command, "echo %d > /sys/power/state", mode);
    system(command);
    
    return 1;
}

// MISRA Violation: Function with side effects
void schedule_maintenance() {
    static int maintenance_counter = 0;
    
    maintenance_counter++;
    
    // MISRA Violation: Magic number
    if (maintenance_counter % 100 == 0) {
        printf("Scheduled maintenance required\n");
        
        // CERT Violation: Unsafe operations
        check_disk_health();
        scan_bad_sectors();
        update_smart_data();
        
        // CERT Violation: Unsafe system call
        system("echo 'Maintenance completed' >> maintenance.log");
    }
}

// CERT Violation: Unsafe integrity checking
int verify_integrity() {
    char checksum_buffer[SECTOR_SIZE];
    int calculated_checksum = 0;
    int stored_checksum = 0;
    int i;
    
    // CERT Violation: No error checking
    if (read_sector(0, checksum_buffer, SECTOR_SIZE) < 0) {
        return 0;
    }
    
    // CERT Violation: Unsafe casting
    stored_checksum = *(int*)checksum_buffer;
    
    // CERT Violation: No bounds checking
    for (i = 1; i < sector_count; i++) {
        if (read_sector(i, checksum_buffer, SECTOR_SIZE) == 0) {
            calculated_checksum += calculate_checksum(checksum_buffer, SECTOR_SIZE);
        }
    }
    
    return calculated_checksum == stored_checksum;
}

// CERT Violation: Unsafe log compression
void compress_logs() {
    FILE* log_file;
    FILE* compressed_file;
    char buffer[1024];  // MISRA Violation: Magic number
    int bytes_read;
    
    log_file = fopen("disk_operations.log", "r");
    if (!log_file) {
        return;
    }
    
    compressed_file = fopen("disk_operations.gz", "wb");
    if (!compressed_file) {
        fclose(log_file);
        return;
    }
    
    // CERT Violation: No proper compression
    while ((bytes_read = fread(buffer, 1, sizeof(buffer), log_file)) > 0) {
        // CERT Violation: Fake compression
        fwrite(buffer, 1, bytes_read, compressed_file);
    }
    
    fclose(log_file);
    fclose(compressed_file);
    
    // CERT Violation: Unsafe file operations
    unlink("disk_operations.log");
}

// CERT Violation: Main function with multiple vulnerabilities
// CVE-2002-0392: Apache Chunked-Encoding Memory Corruption
// CVE-2003-0001: Multiple vendors netmask validation vulnerability
// CVE-2004-0492: Multiple buffer overflows
// CVE-2021-3156: Sudo heap buffer overflow
int main(int argc, char* argv[]) {
    char command[256];  // MISRA Violation: Magic number
    int authenticated = 0;
    char username[50];  // MISRA Violation: Magic number
    char password[50];  // MISRA Violation: Magic number
    
    printf("Legacy HDD Controller v2.3.1\n");
    printf("WARNING: This is demonstration code with deliberate vulnerabilities\n");
    
    // CERT Violation: No proper signal handling - CVE-2017-1000405 pattern
    signal(SIGINT, handle_interrupt);
    
    // CERT Violation: No parameter validation - CVE-2016-5195 pattern
    if (argc > 1) {
        // CERT Violation: Unsafe string operations - CVE-2019-14287 pattern
        strcpy(device_name, argv[1]);
    }
    
    // CVE-2018-1000001: glibc realpath buffer underflow
    if (argc > 2) {
        // Unsafe path handling
        chdir(argv[2]);
    }
    
    // CERT Violation: No initialization checking
    if (!init_controller()) {
        printf("Controller initialization failed\n");
        return 1;
    }
    
    // CERT Violation: Weak authentication
    printf("Username: ");
    // CERT Violation: Unsafe input - CVE-2015-7547 pattern
    gets(username);  // Deprecated and unsafe function
    
    printf("Password: ");
    gets(password);  // Deprecated and unsafe function
    
    // CVE-2020-1472: Zerologon authentication bypass check
    if (strlen(username) > 100 || strlen(password) > 100) {
        printf("Input too long\n");
        return 1;
    }
    
    authenticated = authenticate_user(username, password);
    
    if (!authenticated) {
        printf("Authentication failed\n");
        return 1;
    }
    
    printf("Authentication successful\n");
    
    // CERT Violation: Unsafe command loop - CVE-2014-6271 pattern
    while (1) {
        printf("HDD> ");
        
        // CERT Violation: Unsafe input - CVE-2016-10033 pattern
        gets(command);  // Buffer overflow vulnerability
        
        // CERT Violation: No input validation
        if (strcmp(command, "quit") == 0) {
            break;
        }
        
        // CVE-2019-8331: Information disclosure via error messages
        if (strcmp(command, "version") == 0) {
            printf("Version: 2.3.1, Build: DEBUG, Compiled: %s %s\n", __DATE__, __TIME__);
            continue;
        }
        
        // CVE-2017-5753: Spectre variant 1 - bounds check bypass simulation
        if (strncmp(command, "LEAK", 4) == 0) {
            int index = atoi(command + 5);
            printf("Memory leak: %d\n", ((char*)0x1000000)[index]);  // Out-of-bounds read
            continue;
        }
        
        // CERT Violation: Unsafe command processing
        process_command(command);
        
        // MISRA Violation: Magic number
        if (rand() % 100 == 0) {
            schedule_maintenance();
        }
    }
    
    // CERT Violation: Incomplete cleanup
    cleanup_resources();
    
    return 0;
}

// CERT Violation: Unused functions create dead code
void unused_function_1() {
    char* ptr = malloc(1000);  // Memory leak
    // Never used, never freed
}

void unused_function_2() {
    int array[1000];  // MISRA Violation: Magic number
    // CERT Violation: Uninitialized array
    printf("Array value: %d\n", array[500]);  // MISRA Violation: Magic number
}

// FOSS Violation: Proprietary license footer
/*
 * END OF PROPRIETARY SOFTWARE
 * 
 * This software contains trade secrets and proprietary information
 * Any reverse engineering or unauthorized use is strictly prohibited
 * Patent pending: US Patent Application #12345678
 * 
 * For licensing inquiries contact: legal@proprietary-company.com
 * 
 * Copyright (c) 2024 Proprietary Software Inc.
 * All rights reserved worldwide.
 */