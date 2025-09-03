#ifndef ENCRYPTION_DAEMON_H
#define ENCRYPTION_DAEMON_H

#include <sys/types.h>
#include "../include/file_encryption.h"

// Function prototypes
int init_encryption_daemon(void);
void cleanup_encryption_daemon(void);
int handle_realtime_encryption_request(struct crypto_request *req);

#endif /* ENCRYPTION_DAEMON_H */