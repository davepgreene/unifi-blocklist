# unifi-blocklist

Pull various IP reputation drop lists and format them for Unifi Network dynamic
lists.

## Lists

In `Settings -> Overview` scroll down to `Network Lists` and click `Create New`.

```
Name: CINS Army
Type: IPv4
Source: Dynamic
URL: https://raw.githubusercontent.com/davepgreene/unifi-blocklist/main/lists/cins_army.txt
Update Interval: 24 Hours
Description: https://github.com/davepgreene/unifi-blocklist
```

```
Name: Spamhaus IPv4
Type: IPv4
Source: Dynamic
URL: https://raw.githubusercontent.com/davepgreene/unifi-blocklist/main/lists/spamhaus_ipv4.txt
Update Interval: 24 Hours
Description: https://github.com/davepgreene/unifi-blocklist
```

```
Name: Spamhaus IPv6
Type: IPv6
Source: Dynamic
URL: https://raw.githubusercontent.com/davepgreene/unifi-blocklist/main/lists/spamhaus_ipv6.txt
Update Interval: 24 Hours
Description: https://github.com/davepgreene/unifi-blocklist
```

```
Name: Vetter IPv4
Type: IPv4
Source: Dynamic
URL: https://raw.githubusercontent.com/davepgreene/unifi-blocklist/main/lists/vetter_ipv4.txt
Update Interval: 24 Hours
Description: https://github.com/davepgreene/unifi-blocklist
```

```
Name: Vetter IPv6
Type: IPv6
Source: Dynamic
URL: https://raw.githubusercontent.com/davepgreene/unifi-blocklist/main/lists/vetter_ipv6.txt
Update Interval: 24 Hours
Description: https://github.com/davepgreene/unifi-blocklist
```

In `Settings -> Policy Engine --> Policy Table` click `Create New Policy`.

```
Name: <List Name>
Source Zone:
  - External
  - IP -> List -> <List Name>
  - Port: Any
Action: Block
Destination Zone:
  - Internal
```

Add another policy with the same settings as above except the `Destination Zone` is `Gateway` so port forwards and the gateway itself is covered.
