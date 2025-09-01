module github.com/morizta/ebpf-file-encryption

go 1.23

require (
	github.com/cilium/ebpf v0.16.0
	github.com/spf13/cobra v1.8.1
	github.com/spf13/viper v1.19.0
	go.uber.org/zap v1.27.0
	google.golang.org/grpc v1.67.1
	google.golang.org/protobuf v1.35.1
	github.com/prometheus/client_golang v1.20.5
	github.com/hashicorp/vault/api v1.15.0
	github.com/miekg/pkcs11 v1.1.1
	github.com/stretchr/testify v1.9.0
	go.uber.org/mock v0.5.0
	golang.org/x/crypto v0.28.0
	golang.org/x/sys v0.26.0
	github.com/fsnotify/fsnotify v1.7.0
	github.com/hashicorp/golang-lru/v2 v2.0.7
	github.com/golang-migrate/migrate/v4 v4.18.1
	github.com/lib/pq v1.10.9
	github.com/redis/go-redis/v9 v9.7.0
	github.com/segmentio/kafka-go v0.4.47
	github.com/opentelemetry/opentelemetry-go v1.32.0
	github.com/opentelemetry/opentelemetry-go-contrib/instrumentation/google.golang.org/grpc/otelgrpc v0.56.0
	github.com/gorilla/mux v1.8.1
	github.com/golang-jwt/jwt/v5 v5.2.1
	github.com/google/uuid v1.6.0
	go.etcd.io/bbolt v1.3.11
	github.com/pkg/errors v0.9.1
	github.com/aws/aws-sdk-go-v2 v1.32.2
	github.com/aws/aws-sdk-go-v2/service/kms v1.37.2
	github.com/aws/aws-sdk-go-v2/config v1.28.0
)