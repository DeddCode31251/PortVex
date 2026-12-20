""" Old version
# #~[Functions]~#

def parse_arguments():
    parser = argparse.ArgumentParser(
        description="PortVex - Network Reconnaissance Tool"
    )

    parser.add_argument(
        "-i",
        "--ip",
        required=True,
        help="Target IP address"
    )

    parser.add_argument(
        "-p",
        "--port",
        type=int,
        help="Single TCP port (current mode)"
    )

    parser.add_argument(
        "--mode",
        choices=["current","common","full"],
        default="common",
        help="Scanning mode"
    )

    parser.add_argument(
        "-t",
        "--timeout",
        type=float,
        default=1.0,
        help="Connection timeout in seconds (default: 1.0)"
    )

    parser.add_argument(
        "-w",
        "--workers",
        type=int,
        default=100,
        help="Maximum concurrent workers (default: 100)"
    )

    parser.add_argument(
        "--json",
        metavar="FILE",
        help="Export results as JSON file"
    )

    parser.add_argument(
        "--txt",
        metavar="FILE",
        help="Export results as TXT file"
    )

    args = parser.parse_args()

    # Validate IP
    try:
        ipaddress.ip_address(args.ip)
    except ValueError:
        parser.error("Invalid IP address.")
    
    # Validate PORT
    if args.mode == "current":
        if args.port is None:
            parser.error("Current mode requires -p.")
        if not 1 <= args.port <= 65535:
            parser.error("Port must be between 1 and 65535.")
    elif args.port is not None:
        parser.error("-p can only be used with current mode.")
    if args.timeout <= 0:
        parser.error("Timeout must be greater than zero.")
    if args.workers < 1 or args.workers > 500:
        parser.error("Workers must be between 1 and 500.")
    
    return args

# Port Selection function
def get_ports(mode, port=None):
    
    if mode == "current":
        return [port]
    
    elif mode=="common":
        return COMMON_PORTS.copy()
    
    elif mode =="full":
        return list(range(1,65536))
    return []

# Identify service function
def identify_service(port):
    try: 
        return socket.getservbyport(port, "tcp")
    except OSError:
        return "Unknown"

# Progess Bar
def show_progress(completed, total, width=35):
    if total == 0:
        return
    
    percentage = completed/total
    filled = int(width * percentage)
    bar = "#" * filled + '-' * (width - filled)

    sys.stdout.write(
        f"\r{Colors.CYAN}"
        f"[{bar}]"
        f"{percentage * 100:5.1f}%"
        f" | {completed}/{total} ports"
        f"{Colors.RESET}"
    )

    sys.stdout.flush()
# Scan port Function
def scan_port(ip, port, timeout):

    result = {
        "port": port,
        "state": "closed/filtered",
        "service": identify_service(port),
        "error": None
    }

    try:
        with socket.create_connection(
            (ip, port),
            timeout=timeout
        ):

            result["state"] = "open"
    except ConnectionRefusedError:
        result["state"] = "closed"

    except socket.timeout:
        result["state"] = "filtered/timeout"
    
    except OSError as error:
        result["state"] = "error"
        result["error"] = str(error)
    
    return result

# Scanning Engine function
def display_summary(ip, mode, results, duration):
    
    open_ports = [
        result for result in results
        if result["state"] == "open"
    ]

    closed_ports = [
        result for result in results
        if result["state"] == "closed"
    ]

    filtered_ports = [
        result for result in results
        if result["state"] == "filtered/timeout"
    ]

    error_ports = [
        result for result in results
        if result['state'] == "error"
    ]

    print_section("SCAN SUMMARY")
    print(f"Target IP: {ip}")
    print(f"Scan Mode: {mode.upper()}")
    
    print(f"Total scanned: {len(results)}")
    print(f"Open ports: {len(open_ports)}")
    print(f"Closed ports: {len(closed_ports)}")
    print(f"Filtered ports: {len(filtered_ports)}")
    print(f"Errors: {len(error_ports)}")

    print(f"Duration: {duration:.2f} seconds")
    print_section("OPEN PORTS")

    if open_ports:
        for result in open_ports:
            print(
                f"{result['port']:<8}"
                f"{result['service']}"
            )
    else:
        print_warning('No open ports discovered.')
    
    print("\n" + "*" *10)

# TXT Export function
def export_txt(filename, ip,mode, results,duration):
    open_ports = [r for r in results if r['state'] == 'open']
    closed_ports = [r for r in results if r['state'] == 'closed']
    filtered_ports = [r for r in results if r['state'] == 'filtered/timeout']
    error_ports = [r for r in results if r['state'] == 'error']

    report = { 
        "tool": "PortVex",
        "version": VERSION,
        
        "target": ip,
        "mode": mode,

        "timestamp": datetime.now().isoformat(),
        "duration": round(duration, 3),
        "total_ports": len(results),
        "results": results
    }

    try: 
        with open(filename, 'w', encoding='utf-8') as file:
            file.write("*"*10+"\n")
            file.write("PORTVEX SCAN REPORT\n")
            file.write("*"*10+"\n")

            file.write("[ SCAN INFORMATION ]\n")
            file.write("-" * 10 + "\n")

            # General Information
            file.write(f"Tool: {report['tool']}\n")
            file.write(f"Version: {report['version']}\n")
            file.write(f"Target: {report['target']}\n")
            file.write(f"Mode: {report['mode']}\n")
            file.write(f"Timestamp: {report['timestamp']}\n")
            file.write(f"Duration: {report['duration']} seconds \n")
            file.write(f"Total ports: {report['total_ports']} \n\n")

            # Statistics
            file.write("[ SCAN STATISTICS ]\n")
            file.write("*" * 10 + '\n')
            file.write(f"Open ports: {len(open_ports)}\n")
            file.write(f"Closed ports: {len(closed_ports)}\n")
            file.write(f"Filtered ports: {len(filtered_ports)}\n")
            file.write(f"Errors: {len(error_ports)}\n\n")

            # Port results
            file.write("[ PORT RESULTS ]\n")
            file.write("-" * 10 + "\n")

            if results:
                file.write(f"{'PORT':<12}{'SERVICE':<20}{'STATE'}\n")
                file.write('-'*10+ '\n')
                
                for result in results:
                    file.write(
                        f"{result['port']:<12}"
                        f"{result['service']:<20}"
                        f"{result['state'].upper()}\n"
                    )
            else:
                file.write("No scan results available.\n")
            file.write("*"*10 + "\n")
            file.write("END OF PORTVEX REPORT\n") 
            file.write( "*" * 10 +'\n')

            print_success(f"TXT report saved to {filename}")
    except (OSError, TypeError) as error:
        print_error(f"Failed to export TXT report: {error}")


            
# JSON Export function
def export_json(filename,ip,mode,results,duration):
    report = {
        "tool": "PortVex",
        "version": VERSION,
        
        "target": ip,
        "mode": mode,

        "timestamp": datetime.now().isoformat(),
        "duration": round(duration, 3),
        "total_ports": len(results),
        "results": results
    }

    try:
        with open(filename, 'w', encoding="utf-8") as file:
            json.dump(
                report,
                file,
                indent=4
            )
        print_success(f"Report exported to {filename}")
    except OSError as error:
        print_error(f"Could not export report: {error}")
    


# Scan-Target function
def scan_target(ip ,ports ,timeout, workers):

    start_time = time.time()
    results = []

    total_ports = len(ports)
    completed_ports = 0

    print_info(f"Starting scan against {ip}")
    print_info(f"Scanning {total_ports} TCP ports...")

    with ThreadPoolExecutor(max_workers=workers) as executor:
        futures = [
            executor.submit(scan_port, ip, port, timeout)
            for port in ports
        ]

        for future in as_completed(futures):
            result = future.result()

            if result is not None:
                results.append(result)
            completed_ports += 1

            show_progress(completed_ports, total_ports)
    duration = time.time() - start_time

    # Sort results by port number
    results.sort(key=lambda result: result["port"])
    print_success("Scanning completed!")

    return results, duration

def print_section(title):
    print("\n" + "*" *10)
    print(title)
    print("*" * 10)
# Print-info function(loading)
def print_info(message):
    print(f"{message}")

# Print-Success function(loading)
def print_success(message):
    print(f"{message}")

# Print-Error function(loading)
def print_error(message):
    print(f"{message}")

# Print-Warning function(loading)
def print_warning(message):
    print(f"{message}")

# Print-Banner function(loading)
def print_banner():
    print(f"{Banner}")



# #~[Main loop]~#
def main():
    args = parse_arguments()

    print_banner()

    # Get Ports
    ports = get_ports(
        args.mode,
        args.port
    )

    if not ports:
        print_error("No ports selected.")
        return
    
    # start scan
    results, duration = scan_target(
        args.ip, 
        ports,
        args.timeout,
        args.workers
    )

    # Display results
    display_summary(
        args.ip,
        args.mode,
        results,
        duration
    )

    # Export TXT
    if args.txt:
        export_txt(
            args.txt,
            args.ip,
            args.mode,
            results,
            duration
        )
    # Export JSON
    if args.json:

        export_json(
            args.json,
            args.ip,
            args.mode,
            results,
            duration
        )

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print_warning("\nScan interrupted by user.")
"""

