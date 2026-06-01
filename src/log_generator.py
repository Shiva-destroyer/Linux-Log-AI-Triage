import time
import random
import os
from datetime import datetime

LOG_FILE = "data/test_auth.log"
HOST = "arch"  # Anonymized Hostname

# APT Simulation: Fixed pools so the AI Cache successfully triggers
USERS_BRUTE = ["root", "admin", "postgres"]
USERS_LEGIT = ["root", "arch"]  # Anonymized Usernames
ATTACKER_IPS = ["103.45.67.89", "45.226.98.54", "185.11.22.33", "8.8.4.4"]

def generate_log_entry():
    now = datetime.now().strftime("%b %d %H:%M:%S")
    pid = random.randint(10000, 65535)
    port = random.randint(1024, 65535)
    
    # 85% Noise, 15% Attacks
    event_type = random.choices(
        ["ssh_brute", "ssh_success", "sudo_fail", "sudo_success", "cron_noise"],
        weights=[7, 5, 3, 5, 80], 
        k=1
    )[0]

    if event_type == "ssh_brute":
        user = random.choice(USERS_BRUTE)
        ip = random.choice(ATTACKER_IPS)
        return f"{now} {HOST} sshd[{pid}]: Failed password for {user} from {ip} port {port} ssh2"
        
    elif event_type == "ssh_success":
        user = random.choice(USERS_LEGIT)
        return f"{now} {HOST} sshd[{pid}]: Accepted publickey for {user} from 10.0.0.5 port {port} ssh2"
        
    elif event_type == "sudo_fail":
        user = random.choice(USERS_LEGIT)
        return f"{now} {HOST} sudo: pam_unix(sudo:auth): authentication failure; logname={user} uid=1000 euid=0 tty=/dev/pts/0 ruser={user} rhost=  user={user}"
        
    elif event_type == "sudo_success":
        user = random.choice(USERS_LEGIT)
        return f"{now} {HOST} sudo:    {user} : TTY=pts/0 ; PWD=/home/{user} ; USER=root ; COMMAND=/usr/bin/cat /etc/shadow"
        
    elif event_type == "cron_noise":
        return f"{now} {HOST} CRON[{pid}]: pam_unix(cron:session): session opened for user root(uid=0) by (uid=0)"

if __name__ == "__main__":
    print(f"[*] Starting Stealth APT Log Generator... Writing to {LOG_FILE}")
    os.makedirs("data", exist_ok=True)
    
    try:
        with open(LOG_FILE, "a") as f:
            while True:
                log_entry = generate_log_entry()
                f.write(log_entry + "\n")
                f.flush()
                print(f"[+] Injected: {log_entry}")
                
                # SLEEP TUNING: 2 to 4 seconds of delay
                time.sleep(random.uniform(2.0, 4.0))
    except KeyboardInterrupt:
        print("\n[*] Stopping Log Generator.")