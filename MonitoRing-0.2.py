import pyshark
import csv
import os
from datetime import datetime

def display_banner():
    banner = r"""
    ##########################################################
    #                                                        #
    #  __  __             _ _        _____  _                #
    # |  \/  | ___  _ __ (_) |_ ___ |  __ \(_)_ __   __ _    #
    # | |\/| |/ _ \| '_ \| | __/ _ \| |__) | | '_ \ / _` |   #
    # | |  | | (_) | | | | | || (_) |  _  /| | | | | (_| |   #
    # |_|  |_|\___/|_| |_|_|\__\___/|_| \_\|_|_| |_|\__, |   #
    #                                               |___/    #
    #                                                        #
    #                       v0.2    Demo by: Benn Jordan     #
    #                                                        #
    ##########################################################
    
    This is a demonstration of how law enforcement or a
    tech-savvy creep can monitor your every move if you
    have a Ring camera in or around your home.
    
    """
    print(banner)

def get_user_config():
    # 1. PCAP Path
    while True:
        file_path = input("\nEnter the path to your PCAP file: ").strip().replace('"', '').replace("'", "")
        if os.path.exists(file_path) and file_path.lower().endswith(('.pcap', '.pcapng', '.cap')):
            break
        print("Error: Invalid file path. Please ensure it's a .pcap or .pcapng file.")

    # 2. IP Configurations, change the default if you want to run a lot of scans without typing it in over and over.
    print("\n--- Network Configuration ---")
    cam_input = input("Enter the Ring Camera IP [Default: 172.16.42.163]: ").strip()
    camera_ip = cam_input if cam_input else "172.16.42.163"

    view_input = input("Enter the Viewing Device IP (Phone/Tablet): ").strip()
    viewer_ip = view_input if view_input else "172.16.42.100" # Generic default

    # 3. Threshold, this can be different for every network and camera.
    print("\n--- Threshold Configuration ---")
    try:
        user_thresh = input("Set Sensitivity Threshold in KB/s [Default: 500]: ").strip()
        threshold_kb = int(user_thresh) if user_thresh else 500
    except ValueError:
        threshold_kb = 500

    return file_path, camera_ip, viewer_ip, threshold_kb * 1024

def run_audit():
    display_banner()
    file_path, camera_ip, viewer_ip, threshold_bytes = get_user_config()
    
    log_file = f"Dual_Audit_{datetime.now().strftime('%H%M%S')}.csv"
    
    # Filter for both the camera and the viewing device
    display_filter = f"ip.addr == {camera_ip} or ip.addr == {viewer_ip}"
    cap = pyshark.FileCapture(file_path, display_filter=display_filter)
    
    # Separate tracking output for each device
    camera_traffic = {}
    viewer_traffic = {}
    packet_count = 0
    
    print(f"\n[!] Scanning PCAP...")
    print(f"    [Tracking] Camera: {camera_ip}")
    print(f"    [Tracking] Viewer: {viewer_ip}")
    
    try:
        for pkt in cap:
            packet_count += 1
            ts = int(float(pkt.sniff_timestamp))
            length = int(pkt.length)
            
            # Attribute traffic to the correct device
            if hasattr(pkt, 'ip'):
                if pkt.ip.src == camera_ip or pkt.ip.dst == camera_ip:
                    camera_traffic[ts] = camera_traffic.get(ts, 0) + length
                
                if pkt.ip.src == viewer_ip or pkt.ip.dst == viewer_ip:
                    viewer_traffic[ts] = viewer_traffic.get(ts, 0) + length
            
            if packet_count % 200 == 0:
                print(f"    Processed {packet_count} packets...", end='\r')

        if packet_count == 0:
            print(f"\n\n[X] No traffic found for these IPs. Check your network settings.")
            return

        print(f"\n\n[+] Found {packet_count} packets. Generating Creepy Report...")

        # Write CSV with dedicated Movement and Live Viewing fields
        with open(log_file, mode='w', newline='') as f:
            writer = csv.writer(f)
            writer.writerow(['Timestamp', 'Camera_KBps', 'Viewer_KBps', 'Event_Type'])
            
            # Combine all unique timestamps from both devices
            all_times = sorted(set(list(camera_traffic.keys()) + list(viewer_traffic.keys())))
            
            for sec in all_times:
                cam_bytes = camera_traffic.get(sec, 0)
                view_bytes = viewer_traffic.get(sec, 0)
                
                cam_kb = cam_bytes / 1024
                view_kb = view_bytes / 1024
                readable_time = datetime.fromtimestamp(sec).strftime('%H:%M:%S')
                
                # Logic stuff
                events = []
                if cam_bytes > threshold_bytes:
                    events.append("Movement")
                if view_bytes > threshold_bytes:
                    events.append("Live Viewing")
                
                event_label = " & ".join(events) if events else "Idle"
                
                writer.writerow([readable_time, f"{cam_kb:.2f}", f"{view_kb:.2f}", event_label])
                
                if event_label != "Idle":
                    print(f"[{readable_time}] {event_label:<25} | Cam: {cam_kb:>7.1f} KB/s | View: {view_kb:>7.1f} KB/s")

        print(f"\n[+] Audit Complete. File saved: {log_file}")

    except Exception as e:
        print(f"\n[X] Error during analysis: {e}")
    finally:
        cap.close()

if __name__ == "__main__":
    run_audit()