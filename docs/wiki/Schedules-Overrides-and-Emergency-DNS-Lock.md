# Schedules, Overrides, and Emergency DNS Lock

## Schedule a service rule

1. Open **Settings → Filtering Policies → Allow / Deny** and select the target group, or open **Clients & Groups → Client Inspector** for one device.
2. Select a service in the service catalog and choose its block state.
3. Open the timing control and choose **Permanent**, **Timer**, or **Schedule**.
4. For **Timer**, use a preset/custom duration. For **Schedule**, choose start/end times and active days. Save the policy.

The default recurring schedule editor values are 15:00–18:00, Monday through Friday; change them before saving if those hours are not intended. Recurring schedules use the appliance's local timezone; the UI does not expose a separate timezone selector. Active service rules are compiled in the background.

## Block all DNS from one client

To block DNS queries from a single device, open **Clients & Groups**, select the device, and use **Client Policy Override** in Client Inspector. Select **Block All Access**, choose **Indefinite** or a timer/schedule, then apply the block. The active override is shown in the inspector and can be removed with **Revoke ×**. If a group override already governs that client, remove or revoke the group override first.

This blocks DNS requests only when they reach Bastion; it does not disable the device's network connection or block other protocols. A secondary resolver, encrypted DNS, or VPN may bypass the DNS policy. See [Client Inspector](Client-Inspector.md#block-one-devices-dns-completely).

## Temporary client/group override

The override controls are in **Settings → Filtering Policies → Allow / Deny**, under **Client & Group Policy Overrides**. Choose **Temp Bypass** or **Block All Access**, select a client or group, choose 15m, 30m, 60m, Indefinite, or Custom, optionally add a note, and click **Activate Temp Bypass** / the corresponding block action. Active overrides are listed on the page and can be revoked early.

A device override follows that device's MAC address, including to a new IP address and across restarts. Another device that receives the old address is not affected and can be given its own override. Overrides saved by an earlier version are tied to whichever device holds the address when Bastion is upgraded. See [Policies, Clients, Groups, and Subnets](Policies-Clients-Groups-and-Subnets.md#service-policies).

Timers expire automatically and normal Shield/service policy resumes. Indefinite overrides have no timer and remain until revoked. Scheduled policy timers and service schedules are evaluated by a background policy worker. Duration parsing clamps finite overrides to a maximum of 30 days; a zero/indefinite value has no expiry.

A client/group temporary bypass is evaluated before domain filtering and forwards DNS for that target. A Block All Access override sinkholes the selected client/group, subject to the earlier custom allow rule ordering shown in [Policy Evaluation Precedence](Policies-Clients-Groups-and-Subnets.md). Read that table before using exceptions with broad scope.

## Per-group DNS Lock

A group can have **Block All Access** enabled from group management. This is persistent until disabled, unlike a timed override. Check the selected group and its membership before saving; the built-in **All** group affects every client.

## Emergency DNS Lock

The **Emergency DNS Lock** control in the dashboard sidebar opens a confirmation dialog. Activating it enables Emergency DNS Lock for 15 minutes. The interface displays the remaining time and refreshes the status. It can be disabled early from the same control. This Emergency DNS Lock is persisted by Bastion and expires automatically.

Emergency DNS Lock has local-management exemptions in the resolver: loopback DNS, private reverse lookups, and conditional local-domain queries remain available. It blocks other DNS forwarded through the listener. It does not change firewall rules, stop non-DNS traffic, or prevent clients from bypassing Bastion with another resolver.
