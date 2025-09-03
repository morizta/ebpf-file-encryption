#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include "../include/file_encryption.h"
#include "../crypto/crypto_client.h"
#include "../crypto/transparent_encryption.h"

int main() {
    printf("Real-time Encryption Test\n");
    printf("========================\n");
    
    // Initialize crypto client
    if (init_crypto_client("standalone://localhost") < 0) {
        fprintf(stderr, "Failed to initialize crypto client\n");
        return 1;
    }
    
    // Initialize transparent encryption
    if (init_transparent_encryption() < 0) {
        fprintf(stderr, "Failed to initialize transparent encryption\n");
        cleanup_crypto_client();
        return 1;
    }
    
    // Create a test file
    const char *test_filename = "/tmp/test_realtime_encryption.txt";
    const char *test_data = "This is test data for real-time encryption. It should be encrypted on-the-fly.";
    size_t data_size = strlen(test_data);
    
    printf("Creating test file: %s\n", test_filename);
    
    // Write data to file (this should trigger real-time encryption)
    int fd = open(test_filename, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) {
        perror("open");
        cleanup_transparent_encryption();
        cleanup_crypto_client();
        return 1;
    }
    
    ssize_t written = write(fd, test_data, data_size);
    if (written != (ssize_t)data_size) {
        perror("write");
        close(fd);
        cleanup_transparent_encryption();
        cleanup_crypto_client();
        return 1;
    }
    
    close(fd);
    printf("Wrote %zd bytes to file\n", written);
    
    // Read data back (this should trigger real-time decryption)
    char read_buffer[1024];
    fd = open(test_filename, O_RDONLY);
    if (fd < 0) {
        perror("open");
        cleanup_transparent_encryption();
        cleanup_crypto_client();
        return 1;
    }
    
    ssize_t read_bytes = read(fd, read_buffer, sizeof(read_buffer) - 1);
    if (read_bytes < 0) {
        perror("read");
        close(fd);
        cleanup_transparent_encryption();
        cleanup_crypto_client();
        return 1;
    }
    
    close(fd);
    read_buffer[read_bytes] = '\0';
    
    printf("Read %zd bytes from file\n", read_bytes);
    printf("Data: %s\n", read_buffer);
    
    // Verify data integrity
    if (strcmp(test_data, read_buffer) == 0) {
        printf("✓ Data integrity verified - encryption/decryption working correctly\n");
    } else {
        printf("✗ Data integrity check failed\n");
        printf("Expected: %s\n", test_data);
        printf("Got: %s\n", read_buffer);
    }
    
    // Check if file is actually encrypted on disk
    struct stat file_stat;
    if (stat(test_filename, &file_stat) == 0) {
        printf("File size on disk: %ld bytes\n", file_stat.st_size);
        
        // Read raw file content to see if it's encrypted
        FILE *file = fopen(test_filename, "rb");
        if (file) {
            char *raw_data = malloc(file_stat.st_size + 1);
            if (raw_data) {
                size_t raw_read = fread(raw_data, 1, file_stat.st_size, file);
                raw_data[raw_read] = '\0';
                
                // Check if raw data contains our original text
                if (strstr(raw_data, test_data) != NULL) {
                    printf("⚠ File appears to be stored in plaintext\n");
                } else {
                    printf("✓ File appears to be encrypted on disk\n");
                }
                
                free(raw_data);
            }
            fclose(file);
        }
    }
    
    // Cleanup
    unlink(test_filename);
    cleanup_transparent_encryption();
    cleanup_crypto_client();
    
    printf("\nReal-time encryption test completed\n");
    return 0;
}