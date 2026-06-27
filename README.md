# EDR Basics: Detecting SSH Brute-Force Attacks using Wazuh

## 📋 Overview

This project demonstrates how to detect **SSH brute-force attacks** using **Wazuh** as a SIEM/EDR solution. The lab simulates a real-world brute-force attack against an SSH service using **Hydra**, then walks through how Wazuh's default and custom correlation rules detect failed login attempts, high-volume authentication failures, and — most critically — a successful login following repeated failures (a strong indicator of account compromise).

---

## 🎯 Objective

Detect SSH brute-force attacks on a Linux machine using Wazuh's security monitoring capabilities:
- Simulate an SSH brute-force attack using Hydra
- Analyze authentication logs in Wazuh
- Detect suspicious authentication patterns (failed attempts, high-volume failures, success-after-failure)
- Escalate the most critical pattern — successful login after brute-force — into a high-severity alert

---

## 🛠️ Environment

| Component | Details |
|---|---|
| Wazuh Manager | Linux server |
| Target Machine | CentOS 8 / Ubuntu (SSH enabled) |
| Attacker Machine | Kali Linux (Hydra) |
| Wazuh Version | 4.x |

---

## ⚙️ Configuration Steps

### 1. Install Wazuh Agent on the target machine (CentOS example)
```bash
sudo rpm --import https://packages.wazuh.com/key/GPG-KEY-WAZUH

sudo bash -c 'cat > /etc/yum.repos.d/wazuh.repo << EOF
[wazuh]
gpgcheck=1
gpgkey=https://packages.wazuh.com/key/GPG-KEY-WAZUH
enabled=1
name=EL-\$releasever - Wazuh
baseurl=https://packages.wazuh.com/4.x/yum/
protect=1
EOF'

sudo WAZUH_MANAGER='<WAZUH-SERVER-IP>' yum install -y wazuh-agent
```

### 2. Enable and start the agent
```bash
sudo systemctl daemon-reload
sudo systemctl enable wazuh-agent
sudo systemctl start wazuh-agent
```

### 3. Verify the agent is connected
```bash
sudo /var/ossec/bin/agent_control -l
```
Confirm the target machine shows up with **Status: Active**.

---

## 💥 Attack Simulation

From the attacker machine (Kali), using Hydra:

```bash
hydra -l bashar -P /home/kali/wordlist.txt -t 4 <target-IP> ssh
```

| Flag | Meaning |
|---|---|
| `-l bashar` | Username to attack |
| `-P wordlist.txt` | Password list used for brute-forcing |
| `-t 4` | Number of parallel tasks (reduced to avoid SSH connection limits) |

> 💡 **Key lesson learned:** Running Hydra with too many parallel tasks (the default is 16) can trigger SSH connection limits (`MaxStartups`) or get flagged/dropped, resulting in connection timeouts. Reducing tasks with `-t 4` resolves this in most lab environments.

If a valid password is found, Hydra displays:
```
[22][ssh] host: <target-IP> login: bashar password: <password>
```

---

## 🔍 Detection & Analysis

Alerts were reviewed in **Wazuh Dashboard → Security Events**, filtered with:

```
rule.id:(5551 OR 5712 OR 40112)
```

### Key Indicators Investigated
- Multiple failed SSH login attempts from the same source IP
- High volume of authentication failures in a short period
- A successful login immediately following repeated failed attempts (possible compromise)

### Default Rule That Fired

| Rule ID | Level | Description |
|---|---|---|
| 40112 | 12 | Multiple authentication failures followed by a success |

> 💡 **Key lesson learned:** Wazuh's default ruleset already includes correlation logic for this exact attack pattern — no custom rule was needed to *detect* it. The default rule is mapped to MITRE ATT&CK **T1110 (Brute Force)** and **T1078 (Valid Accounts)**.

---

## 🚨 Escalating to a Critical Alert

Rather than writing detection logic from scratch, the existing rule (40112) was **overridden** to raise its severity to Critical, since a successful login after brute-force attempts is a strong signal of active compromise.

**File:** `/var/ossec/etc/rules/local_rules.xml`

```xml
<group name="local,syslog,sshd,">

  <rule id="100112" level="15" overwrite="yes">
    <if_sid>40112</if_sid>
    <description>CRITICAL: Multiple SSH authentication failures followed by a successful login - possible account compromise.</description>
    <mitre>
      <id>T1110</id>
      <id>T1078</id>
    </mitre>
    <group>authentication_success,brute_force,compromise,</group>
  </rule>

</group>
```

Apply the change:
```bash
sudo systemctl restart wazuh-manager
```

Verify in Wazuh Dashboard:
```
rule.id:100112
```

---

## 📸 Screenshots

> *(Add your screenshots in a `screenshots/` folder and reference them below)*

- `screenshots/01-hydra-attack.png` – Hydra brute-force attack execution
- `screenshots/02-failed-attempts.png` – Multiple failed SSH login alerts
- `screenshots/03-successful-login-alert.png` – Default rule (40112) detecting success-after-failure
- `screenshots/04-critical-alert.png` – Custom escalated Critical alert (rule 100112)

---

## 🧠 Observation

This exercise highlighted how SSH brute-force detection plays a key role in security monitoring and threat prevention. Detecting repeated authentication failures from a single source provides an early warning sign — often well before an attacker succeeds — giving SOC analysts the opportunity to block the offending IP, enforce account lockouts, or tighten SSH hardening before any real damage occurs.

More importantly, correlating *failure followed by success* turns a pile of routine, low-priority logs into a single high-confidence signal that something serious may have happened. Without that correlation, a successful login buried among hundreds of failed attempts could easily be missed — and that one event is exactly the one that matters most.

Key takeaways:
- **Check default rulesets first** – Wazuh already ships with strong correlation logic for common attack patterns; overriding existing rules is often more reliable than building new ones from scratch.
- **`wazuh-logtest` is essential** – Testing log lines directly against the rule engine avoids guesswork about which `rule.id` applies.
- **Network/SSH hardening (MaxStartups, fail2ban, firewalls) affects both the attack and its visibility** – these layers shape how (and whether) an attack succeeds.
- **Severity tuning matters** – Detection isn't just about visibility; it's about making sure the right events are escalated loudly enough for analysts to act immediately.

---

## 🧩 Skills Demonstrated

- Wazuh agent deployment on Linux (CentOS/Ubuntu)
- SSH brute-force attack simulation using Hydra
- Wazuh Discover dashboard analysis and DQL/rule-based queries
- Default rule analysis and `wazuh-logtest` validation
- Custom rule overriding (`overwrite="yes"`) for severity escalation
- MITRE ATT&CK technique mapping (T1110, T1078)
- Network/firewall troubleshooting between attacker and target VMs

---

## 📚 References
- [Wazuh Official Documentation](https://documentation.wazuh.com/)
- [MITRE ATT&CK – T1110: Brute Force](https://attack.mitre.org/techniques/T1110/)
- [MITRE ATT&CK – T1078: Valid Accounts](https://attack.mitre.org/techniques/T1078/)
