#!/bin/bash

# Process Monitoring Utility for CTE-like Testing
# Monitors which processes access guardpoints (protected directories)

set -e

# Colors
BLUE='\033[0;34m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
NC='\033[0m'

# Guardpoints to monitor
GUARDPOINTS=(
    "/var/lib/mysql"
    "/var/encrypted"
    "/opt/secure-app/data"
)

print_header() {
    echo -e "\n${BLUE}====================================================================${NC}"
    echo -e "${BLUE}$1${NC}"
    echo -e "${BLUE}====================================================================${NC}\n"
}

print_info() {
    echo -e "${BLUE}[INFO]${NC} $1"
}

print_success() {
    echo -e "${GREEN}[AUTHORIZED]${NC} $1"
}

print_warning() {
    echo -e "${YELLOW}[SUSPICIOUS]${NC} $1"
}

print_error() {
    echo -e "${RED}[UNAUTHORIZED]${NC} $1"
}

# Check which processes have open files in guardpoints
monitor_guardpoint_access() {
    local guardpoint="$1"
    local guardpoint_name="$2"
    
    if [[ ! -d "$guardpoint" ]]; then
        return 0
    fi
    
    echo -e "\n${BLUE}📁 Monitoring Guardpoint: $guardpoint_name${NC}"
    echo "   Path: $guardpoint"
    echo "   $(date)"
    echo ""
    
    # Use lsof to find processes with open files in the guardpoint
    local processes=$(lsof +D "$guardpoint" 2>/dev/null | tail -n +2 | awk '{print $2 " " $1 " " $9}' | sort -u)
    
    if [[ -z "$processes" ]]; then
        echo "   No active file handles in this guardpoint"
        return 0
    fi
    
    # Header
    printf "   %-8s %-15s %-20s %-s\n" "PID" "PROCESS" "USER" "FILE"
    echo "   ────────────────────────────────────────────────────────────────"
    
    # Process each line
    while read -r pid process file; do
        if [[ -n "$pid" && "$pid" != "PID" ]]; then
            # Get process info
            local user=$(ps -o user= -p "$pid" 2>/dev/null | tr -d ' ')
            local cmd=$(ps -o comm= -p "$pid" 2>/dev/null | tr -d ' ')
            
            # Determine authorization status
            local status="UNKNOWN"
            local color=$NC
            
            case "$cmd" in
                mysqld|mariadbd)
                    if [[ "$guardpoint" == "/var/lib/mysql" ]]; then
                        status="AUTHORIZED"
                        color=$GREEN
                    else
                        status="SUSPICIOUS"
                        color=$YELLOW
                    fi
                    ;;
                mysql|mariadb)
                    if [[ "$guardpoint" == "/var/lib/mysql" ]]; then
                        status="AUTHORIZED"
                        color=$GREEN
                    else
                        status="SUSPICIOUS"  
                        color=$YELLOW
                    fi
                    ;;
                cat|vi|vim|nano|less|more|head|tail)
                    if [[ "$user" == "root" ]]; then
                        status="AUTHORIZED"
                        color=$GREEN
                    else
                        status="UNAUTHORIZED"
                        color=$RED
                    fi
                    ;;
                test-agent|file-encryption-agent)
                    status="AUTHORIZED"
                    color=$GREEN
                    ;;
                *)
                    if [[ "$user" == "root" ]]; then
                        status="REVIEW"
                        color=$YELLOW
                    else
                        status="UNAUTHORIZED"
                        color=$RED
                    fi
                    ;;
            esac
            
            printf "   ${color}%-8s %-15s %-20s %-s${NC}\n" "$pid" "$cmd" "$user" "$(basename "$file")"
        fi
    done <<< "$processes"
}

# Monitor all processes accessing any guardpoint
monitor_all_guardpoints() {
    print_header "CTE-like Guardpoint Access Monitor"
    
    print_info "Monitoring the following guardpoints:"
    for gp in "${GUARDPOINTS[@]}"; do
        if [[ -d "$gp" ]]; then
            echo "  ✓ $gp"
        else
            echo "  ✗ $gp (not found)"
        fi
    done
    
    while true; do
        clear
        print_header "Live Guardpoint Access Monitoring - $(date)"
        
        # Monitor MySQL data guardpoint
        monitor_guardpoint_access "/var/lib/mysql" "MySQL Data Guardpoint"
        
        # Monitor test encrypted guardpoint
        monitor_guardpoint_access "/var/encrypted" "Test Encrypted Guardpoint"
        
        # Monitor application data guardpoint
        monitor_guardpoint_access "/opt/secure-app/data" "Application Data Guardpoint"
        
        echo ""
        print_info "Press Ctrl+C to stop monitoring"
        print_info "Updating every 3 seconds..."
        
        sleep 3
    done
}

# Show current guardpoint status
show_guardpoint_status() {
    print_header "Guardpoint Status Report"
    
    for guardpoint in "${GUARDPOINTS[@]}"; do
        local name=$(basename "$guardpoint")
        echo -e "\n${BLUE}📁 $name Guardpoint${NC}"
        echo "   Path: $guardpoint"
        
        if [[ -d "$guardpoint" ]]; then
            echo "   Status: ✓ Active"
            echo "   Files: $(find "$guardpoint" -type f 2>/dev/null | wc -l)"
            echo "   Size: $(du -sh "$guardpoint" 2>/dev/null | cut -f1)"
            echo "   Permissions: $(stat -c "%A %U:%G" "$guardpoint" 2>/dev/null)"
            
            # Check for recent activity
            local recent_files=$(find "$guardpoint" -type f -mtime -1 2>/dev/null | wc -l)
            if [[ $recent_files -gt 0 ]]; then
                echo "   Recent Activity: $recent_files files modified in last 24h"
            else
                echo "   Recent Activity: No recent modifications"
            fi
        else
            echo "   Status: ✗ Not Found"
        fi
    done
    
    echo ""
    print_info "Database processes:"
    ps aux | grep -E "[m]ysql|[m]ariadb" | while read line; do
        echo "   $line"
    done
}

# Simulate access patterns
simulate_access_patterns() {
    print_header "Simulating CTE-like Access Patterns"
    
    print_info "Creating test files and access patterns..."
    
    # Ensure guardpoints exist
    sudo mkdir -p /var/encrypted /opt/secure-app/data
    
    # Simulate authorized MySQL access
    print_info "Simulating authorized MySQL database access..."
    mysql -u root -e "SHOW DATABASES;" > /dev/null 2>&1 &
    local mysql_pid=$!
    
    # Simulate authorized file access
    print_info "Simulating authorized administrative access..."
    (
        cd /var/encrypted 2>/dev/null || sudo mkdir -p /var/encrypted
        sudo bash -c 'echo "Test file content" > /var/encrypted/test.txt'
        sudo cat /var/encrypted/test.txt > /dev/null
    ) &
    local admin_pid=$!
    
    # Simulate application access
    print_info "Simulating application data access..."
    (
        sudo mkdir -p /opt/secure-app/data
        sudo bash -c 'echo "App data" > /opt/secure-app/data/app.dat'
        sudo tail -f /opt/secure-app/data/app.dat > /dev/null
    ) &
    local app_pid=$!
    
    sleep 2
    
    print_info "Monitoring simulated access patterns..."
    show_guardpoint_status
    
    # Cleanup background processes
    kill $mysql_pid $admin_pid $app_pid 2>/dev/null || true
    wait 2>/dev/null || true
    
    print_info "Access pattern simulation completed"
}

# Main function
main() {
    case "${1:-monitor}" in
        "monitor")
            monitor_all_guardpoints
            ;;
        "status")
            show_guardpoint_status
            ;;
        "simulate")
            simulate_access_patterns
            ;;
        "help"|"-h"|"--help")
            echo "CTE-like Process Monitor"
            echo ""
            echo "Usage: $0 [command]"
            echo ""
            echo "Commands:"
            echo "  monitor   - Live monitoring of guardpoint access (default)"
            echo "  status    - Show current guardpoint status"
            echo "  simulate  - Simulate access patterns for testing"
            echo "  help      - Show this help message"
            echo ""
            echo "Guardpoints monitored:"
            for gp in "${GUARDPOINTS[@]}"; do
                echo "  - $gp"
            done
            ;;
        *)
            echo "Unknown command: $1"
            echo "Use '$0 help' for usage information"
            exit 1
            ;;
    esac
}

# Execute main function
main "$@"