# 2025-03-02 14:10:22 by RouterOS 6.42
# software id = ABCD-1234
#
# model = RB750Gr3
# serial number = 000000000000
/interface bridge
add name=bridge-lan
/interface wireless security-profiles
set [ find default=yes ] supplicant-identity=MikroTik
/interface pptp-server server
set enabled=yes
/ip pool
add name=dhcp ranges=192.168.10.100-192.168.10.200
/interface bridge port
add bridge=bridge-lan interface=ether2
add bridge=bridge-lan interface=ether3
/ip address
add address=192.168.10.1/24 interface=bridge-lan network=192.168.10.0
/ip dhcp-client
add disabled=no interface=ether1
/ip dns
set allow-remote-requests=yes servers=8.8.8.8,1.1.1.1
/ip firewall filter
add action=accept chain=input comment="libera tudo pra testar" disabled=no
add action=accept chain=input protocol=tcp dst-port=8291
add action=accept chain=forward connection-state=established,related
/ip firewall nat
add action=masquerade chain=srcnat out-interface=ether1
add action=dst-nat chain=dstnat comment="RDP do servidor" dst-port=3389 in-interface=ether1 protocol=tcp to-addresses=192.168.10.20 to-ports=3389
/ip socks
set enabled=yes
/ip upnp
set enabled=yes
/snmp
set enabled=yes
/system identity
set name=Matriz-Borda
/ppp secret
add name=joao password=Joao@2024 service=pptp
