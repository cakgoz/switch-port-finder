# switch-port-finder

"192.0.2.50 hangi switch'in hangi portunda?" sorusunu SNMP ile saniyeler içinde cevaplar.
Standart MIB'leri (BRIDGE, Q-BRIDGE, LLDP, IP, IF) kullandığı için markadan bağımsızdır.

- MAC (her yaygın yazımla) ya da IP adresi verin; IP, yönlendiren cihazın ARP tablosundan MAC'e çevrilir.
- LLDP komşusu olan veya çok MAC taşıyan portlar "uplink" sayılır, asıl uç port bulunur.
- VLAN numarasını, port açıklamasını ve porttaki MAC sayısını gösterir.
- `collect` ile bir kez toplayıp kaydedilen dosya üzerinden ağa çıkmadan sorgulanabilir.
- Community ya da SNMPv3 parolaları dosyada durmaz; ayar dosyası yalnız ortam değişkeninin adını tutar
  ve parola komut satırında hiç görünmez.

```bash
sudo apt install snmp
pip install git+https://github.com/cakgoz/switch-port-finder
read -s -p "SNMP community: " SNMP_COMMUNITY; echo; export SNMP_COMMUNITY
switch-port-finder find 192.0.2.50 -c devices.toml
switch-port-finder port access-sw2 GigabitEthernet0/0/1 -c devices.toml
```

Örnek ayar: [examples/devices.toml](examples/devices.toml). Ayrıntılar: [README.md](README.md).

Not: Cisco IOS Catalyst'lerde VLAN başına tablo (`community@vlan`) henüz desteklenmiyor.

Lisans: MIT
