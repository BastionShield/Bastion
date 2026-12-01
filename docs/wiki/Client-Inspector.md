# Client Inspector

Client Inspector is the per-device view for reviewing identity, DNS activity, service restrictions, and client-scoped policy overrides. It is available to administrators; regular (**User**, read-only) accounts can't open it.

## Open the inspector

1. Open **Clients & Groups**.
2. Click a device name in the **Device / Friendly Name** column.

When available, a clickable client label in **Client Activity**, **Live traffic**, or a client ranking detail can also open the same inspector. The inspector follows the selected client profile, which can combine multiple known IPv4 and IPv6 addresses. A device known only by IP may have no MAC address; an address or hostname can also be unavailable when the client is routed or discovery data is missing.

Use **Refresh** in the header to fetch current identity, policy, and recent DNS history. Close with **×** or click the dark area outside the dialog.

## Device details and group membership

The top identity area shows:

| Field | Meaning |
|---|---|
| **Display Name** | The name Bastion currently uses for the device. |
| **IP Addresses** | Known addresses associated with the client profile, including IPv4 and IPv6 when discovered. |
| **MAC Address** | The detected hardware address, when available. |
| **Auto Hostname** | A hostname discovered automatically, commonly from local reverse-DNS/PTR information. |
| **Groups** | The device's current groups. The built-in **All** group applies to all clients. |
| **Last Seen** | When the device was last observed, with an **Active** or **Idle** indicator. |

Group badges have **+ Assign** to open the group selector. Check or uncheck groups and close the selector to apply the membership changes. The built-in **All** membership is the fallback if no custom group remains. An × on a custom group badge removes that membership. Group membership matters because group service rules and group-wide overrides affect their members.

## Set a friendly name

Under the identity fields, enter a **Custom Name** and choose **Save Name**. This changes the label shown in Bastion and does not rename the device on the network. Clear the field and save to return to the automatically selected hostname/address label.

The adjacent traffic summary reports saved query count and blocked count/percentage for the device profile.

## Device Identity & Classification

This panel is added below the name controls and keeps identification under human control; suggestions are not automatically assigned.

- **Detected MAC** shows the observed MAC address or explains that it is unavailable/routed.
- **MAC OUI Vendor** shows a locally derived vendor when the address is recognized. A randomized/local MAC is marked because vendor matching may be unreliable.
- **Bastion Passive Clues** can suggest types from hostname, observed DNS patterns, or MAC vendor. Click a suggestion pill to preselect it; choose **Save Device Type** to confirm it.
- The device-type dropdown can also be selected manually. Current categories and choices are: **Cameras & Security** (Ring Camera / Doorbell; Wyze / Blink / Arlo Camera; Security NVR / DVR), **Phones & Tablets** (Apple iPhone; Apple iPad; Samsung Galaxy Phone / Tablet; Android Phone / Tablet), **Computers** (Apple Mac; Windows PC / Laptop; Linux Workstation / Server; Raspberry Pi), **TV & Streaming** (Apple TV; Samsung Smart TV; Roku; Amazon Fire TV; Sonos / Smart Speaker), and **Smart Home & Network** (Amazon Echo / Alexa; Smart Plug / IoT; Router / Mesh Access Point; Gaming Console; Other / Custom).
- **Optional custom label** lets you add a specific name such as “Living Room TV”. It is saved with the selected type and is limited to 48 characters.
- **Save Device Type** saves the manual classification. **Clear** removes both the selected type and custom label.

Classification affects Bastion's displayed identity and device-type metadata; it is not a guarantee that the passive clues are correct and it does not configure the device itself.

## Client Policy Override

This control applies a temporary or scheduled client-wide DNS policy. Choose one action:

- **Temp Bypass** forwards this client's DNS requests past the ordinary domain filtering chain, subject to higher-priority perimeter/rate-limit and emergency protections.
- **Block All Access** sinkholes DNS requests from this client that reach Bastion, subject to policy precedence such as explicit allow rules.

Choose **15m**, **30m**, **60m**, **Indefinite**, or **Custom**. Custom duration is entered in minutes (1–10,080). The adjacent timing control can keep it **Always**, set a one-shot **Timer**, or set a recurring **Schedule** with start/end times and selected days. Then choose **Activate Temp Bypass** or **Block All Access** to apply the selected action.

When an override is active, its badge shows the action and remaining time or schedule; choose **Revoke ×** to remove it immediately. If the client is already controlled by a group override, the inspector shows that source and disables client override controls. Remove or revoke the group-level override from its owning group before applying a different client-level override.

### Block one device's DNS completely

To make Bastion block all DNS for one device, select **Block All Access**, select **Indefinite** (or choose a finite/custom timer), and apply **Block All Access**. The active status appears in the panel; use **Revoke ×** when normal filtering should resume.

This is a DNS policy, not a command to power off or disconnect the device. It blocks DNS requests that the device sends through Bastion. It does not block other network traffic, and it cannot stop the device from using another resolver, encrypted DNS, a VPN, or a secondary DNS path. See [Users, Security, and Deployment Hardening](Users-Security-and-Deployment-Hardening.md) for other DNS enforcement limits.

## Blocked Services

This panel lets you block a service's catalogued DNS domains for this device. It is a DNS restriction, not an application firewall.

1. Use **Filter services…** to search service names, categories, or associated domains.
2. Use the category pills (**All**, **Social**, **Streaming**, **Gaming**, **Messaging & AI**, and any additional categories shown) to narrow the catalog.
3. Select a service card or its switch to block or unblock it for the selected device.
4. Before applying a new block, use its timing control: **Always**, **Timer**, or **Schedule**. A timer offers 15 minutes, 1 hour, 4 hours, Until Tomorrow, or a custom duration. A recurring schedule lets you set start/end times and active days. Choose **Use this timing**, then apply the service card. Timers expire automatically; scheduled rules follow their selected local schedule.

The summary distinguishes blocks inherited through a group from client-level blocks. A service marked **Blocked via [group]** is controlled by that group. If you try to enable it from this inspector, Bastion warns that removing the inherited rule will enable the service for every device in the affected group(s), not only this client. Confirm **Enable for Everyone** only if that group-wide change is intended. If the client also has its own direct block, removing the group rule may leave this device blocked by its client rule.

There is no per-device “allow this one service despite the group block” switch in this panel. To keep the service blocked for the rest of a group but allow it for one device, change the group design/policy so that the device is not inheriting that service rule, then manage the affected devices explicitly. A client-wide **Temp Bypass** is broader: it bypasses ordinary filtering for all of that client's DNS requests, not just one service.

For the group-level service catalog and timing behavior, see [Policies, Clients, Groups, and Subnets](Policies-Clients-Groups-and-Subnets.md) and [Schedules, Overrides, and Emergency DNS Lock](Schedules-Overrides-and-Emergency-DNS-Lock.md).

## Client DNS Traffic

The traffic table shows up to the 200 most recent saved DNS queries across the known addresses in the selected client profile. The summary above it counts matching stored history, so the summary count can be larger than the rows currently displayed. Stored history is subject to the [query history limits](Operations-Backup-and-Troubleshooting.md#query-history-limits).

Columns show **Time**, **Domain**, **Action**, and **Blocklist / Shield**, followed by a domain action:

- **Domain** filters the table to one observed domain. The option labels include query counts.
- **Action** filters to **All Actions**, **Allow**, **Blocked (All)**, **Shield Block**, or **Block AI**.
- **Reset** clears both traffic filters.
- **Refresh** in the inspector header reloads the data.
- On a blocked row, **Allow ▾** opens scope choices: allow globally for **All Devices**, for one of this client's groups, or for another group. This creates a custom allow rule at that scope; it is not a single-device exception.
- On an allowed row, **Block** adds an active custom block rule for **All Devices**. It is global, not limited to the inspected client.

A domain action affects future DNS decisions after the policy is applied; it does not undo prior requests or erase query history. Use **Settings → Filtering Policies → Allow / Deny** to inspect and manage saved custom rules.
