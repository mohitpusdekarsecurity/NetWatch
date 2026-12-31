netwatch

A small tool that shows the network traffic of your own computer, live.


It can see: IP addresses, ports, site names, packet sizes, time, and DNS questions. It can not see passwords or messages inside HTTPS. Those stay locked.



What it does

Lists each packet as it moves: time, from, to, protocol, size, site name, note.
Marks plain, unlocked data in red (HTTP, Telnet, FTP, old mail ports).
Warns on a traffic jump and on a possible port scan.
Saves every packet to a log file in the logs folder, so you can read it later.

It sees only this computer. Other phones and laptops on your Wi-Fi stay hidden.



Setup on Windows (one time, about 5 minutes)

Install Python Go to https://www.python.org/downloads/ and install it. On the first screen, tick Add python.exe to PATH. This step matters.

Install Npcap Go to https://npcap.com/#download and install it. Npcap is the free driver that lets a program read packets on Windows. During setup, keep the default options.

Put the files in one folder Keep netwatch.py, start-netwatch.bat and requirements.txt together in a folder, for example C:\netwatch.


Run it

Double-click start-netwatch.bat.


It installs the one Python program it needs (Scapy).
It asks Windows for administrator rights. Click Yes. Without this, Windows blocks the tool.

A black window opens and packets start to appear. Stop it with the q key.


If you want to choose a network card (for example Wi-Fi only):



Auto (Plain text)
Copy
python netwatch.py --list-ifaces
python netwatch.py --iface "Wi-Fi"


Keys

Key	What it does
f	Filter. Type an IP, a port, or a site name, for example 443, 8.8.8.8 or google.
c	Clear the filter.
p	Pause or resume the list. The log keeps running.
s	Show a summary and the path of the log file.
h	Show the keys again.
q	Quit.




Find out why an app or a login fails

Start the tool.
Do the action that fails, for example the login.
Read the new lines near that time.
A request goes out, and no answer comes back: the server or the internet path is the problem.
An answer comes back on port 443 with a large size: the server said no. The app shows the error.
Press s. Open the log file in Excel to look at it again.


Check safety

Red lines: data went out with no protection. On a public Wi-Fi, stop and do not log in.
! traffic jump: a sudden flood of packets.
! possible port scan: one machine tried many ports fast. A sign that something is probing your laptop.
Odd site names or odd ports: a program you do not know is talking out. Look at the name.


Limits

Encrypted data (HTTPS) shows only the site name and the size. Not the content.
It sees this computer only.
Wi-Fi packets of other devices need special hardware. This tool does not do that.
Bluetooth is not part of this tool.


Permission

Use this tool only on a computer and network that you own or that you have clear permission to check. Watching other people's traffic without permission is illegal in most countries.



If it does not work

Problem	Fix
"Scapy is not installed"	Run python -m pip install -r requirements.txt in the folder.
No packets appear	Install Npcap. Then run start-netwatch.bat and click Yes on the admin question.
"Python is not installed"	Install Python and tick Add python.exe to PATH, then reboot.
Windows Defender warns	It can warn about packet capture tools. Choose "allow" only if you trust this file, which you can read.
Wrong network card	Run --list-ifaces, then start with --iface "<name>".



You can check the tool without any network:



Auto (Plain text)
Copy
python netwatch.py --selftest

It feeds made-up packets through the reader and prints PASS or FAIL for each rule.