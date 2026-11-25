"""
Curated registry of popular online services and their associated apex, subdomain, and CDN domains
for per-group AdGuard-style service blocking in Bastion.
"""

SERVICE_CATALOG = [
    # ---- Social Media ----
    {
        "id": "tiktok",
        "name": "TikTok",
        "category": "Social Media",
        "monogram": "TT",
        "color": "#ff2d55",
        "primary_domain": "tiktok.com",
        "domains": [
            "tiktok.com", "tiktokcdn.com", "tiktokv.com", "musical.ly",
            "byteoversea.com", "ibyteimg.com", "ttwstatic.com", "tiktokcdn-us.com"
        ],
    },
    {
        "id": "instagram",
        "name": "Instagram",
        "category": "Social Media",
        "monogram": "IG",
        "color": "#e1306c",
        "primary_domain": "instagram.com",
        "domains": [
            "instagram.com", "cdninstagram.com", "ig.me", "igsonar.com"
        ],
    },
    {
        "id": "facebook",
        "name": "Facebook",
        "category": "Social Media",
        "monogram": "FB",
        "color": "#1877f2",
        "primary_domain": "facebook.com",
        "domains": [
            "facebook.com", "fbcdn.net", "fb.com", "fbsbx.com",
            "facebook.net", "m.me", "fb.me"
        ],
    },
    {
        "id": "snapchat",
        "name": "Snapchat",
        "category": "Social Media",
        "monogram": "SC",
        "color": "#eab308",
        "primary_domain": "snapchat.com",
        "domains": [
            "snapchat.com", "sc-cdn.net", "snap-dev.net", "snapkit.com", "snapads.com"
        ],
    },
    {
        "id": "twitter",
        "name": "X / Twitter",
        "category": "Social Media",
        "monogram": "X",
        "color": "#38bdf8",
        "primary_domain": "x.com",
        "domains": [
            "x.com", "twitter.com", "twimg.com", "t.co", "vine.co", "periscope.tv"
        ],
    },
    {
        "id": "reddit",
        "name": "Reddit",
        "category": "Social Media",
        "monogram": "RD",
        "color": "#ff4500",
        "primary_domain": "reddit.com",
        "domains": [
            "reddit.com", "redd.it", "redditmedia.com", "redditstatic.com", "redditinc.com"
        ],
    },
    {
        "id": "pinterest",
        "name": "Pinterest",
        "category": "Social Media",
        "monogram": "PN",
        "color": "#e60023",
        "primary_domain": "pinterest.com",
        "domains": [
            "pinterest.com", "pinimg.com", "pin.it"
        ],
    },

    # ---- Streaming & Video ----
    {
        "id": "youtube",
        "name": "YouTube",
        "category": "Streaming",
        "monogram": "YT",
        "color": "#ff0033",
        "primary_domain": "youtube.com",
        "domains": [
            "youtube.com", "youtu.be", "googlevideo.com", "ytimg.com",
            "youtube-nocookie.com", "youtubei.googleapis.com", "yt3.ggpht.com"
        ],
    },
    {
        "id": "netflix",
        "name": "Netflix",
        "category": "Streaming",
        "monogram": "NF",
        "color": "#e50914",
        "primary_domain": "netflix.com",
        "domains": [
            "netflix.com", "nflxvideo.net", "nflximg.net", "nflxext.com",
            "nflxso.net", "fast.com"
        ],
    },
    {
        "id": "twitch",
        "name": "Twitch",
        "category": "Streaming",
        "monogram": "TW",
        "color": "#9146ff",
        "primary_domain": "twitch.tv",
        "domains": [
            "twitch.tv", "ttvnw.net", "jtvnw.net", "twitchcdn.net", "twitchsvc.net"
        ],
    },
    {
        "id": "disneyplus",
        "name": "Disney+",
        "category": "Streaming",
        "monogram": "D+",
        "color": "#0063e5",
        "primary_domain": "disneyplus.com",
        "domains": [
            "disneyplus.com", "disney-plus.net", "dssott.com", "bamgrid.com", "disney.demdex.net"
        ],
    },
    {
        "id": "hulu",
        "name": "Hulu",
        "category": "Streaming",
        "monogram": "HU",
        "color": "#1ce783",
        "primary_domain": "hulu.com",
        "domains": [
            "hulu.com", "hulustream.com", "huluim.com"
        ],
    },

    # ---- Gaming ----
    {
        "id": "roblox",
        "name": "Roblox",
        "category": "Gaming",
        "monogram": "RB",
        "color": "#ef4444",
        "primary_domain": "roblox.com",
        "domains": [
            "roblox.com", "rbxcdn.com", "robloxlabs.com", "rbx.com"
        ],
    },
    {
        "id": "steam",
        "name": "Steam",
        "category": "Gaming",
        "monogram": "ST",
        "color": "#66c0f4",
        "primary_domain": "store.steampowered.com",
        "domains": [
            "steampowered.com", "steamcommunity.com", "steamstatic.com",
            "steamcontent.com", "steamgames.com", "steamusercontent.com", "s.team"
        ],
    },
    {
        "id": "playstation",
        "name": "PlayStation",
        "category": "Gaming",
        "monogram": "PS",
        "color": "#00439c",
        "primary_domain": "playstation.com",
        "domains": [
            "playstation.com", "playstation.net", "sonyentertainmentnetwork.com"
        ],
    },
    {
        "id": "xboxlive",
        "name": "Xbox Live",
        "category": "Gaming",
        "monogram": "XB",
        "color": "#107c10",
        "primary_domain": "xbox.com",
        "domains": [
            "xboxlive.com", "xbox.com", "xboxservices.com", "gamepass.com"
        ],
    },
    {
        "id": "epicgames",
        "name": "Epic / Fortnite",
        "category": "Gaming",
        "monogram": "EG",
        "color": "#a855f7",
        "primary_domain": "epicgames.com",
        "domains": [
            "epicgames.com", "unrealengine.com", "fortnite.com", "ol.epicgames.com", "easyanticheat.net"
        ],
    },

    # ---- Messaging & AI ----
    {
        "id": "discord",
        "name": "Discord",
        "category": "Messaging & AI",
        "monogram": "DC",
        "color": "#5865f2",
        "primary_domain": "discord.com",
        "domains": [
            "discord.com", "discordapp.com", "discordapp.net", "discord.gg", "discord.media"
        ],
    },
    {
        "id": "whatsapp",
        "name": "WhatsApp",
        "category": "Messaging & AI",
        "monogram": "WA",
        "color": "#25d366",
        "primary_domain": "whatsapp.com",
        "domains": [
            "whatsapp.com", "whatsapp.net", "wa.me"
        ],
    },
    {
        "id": "telegram",
        "name": "Telegram",
        "category": "Messaging & AI",
        "monogram": "TG",
        "color": "#26a5e4",
        "primary_domain": "telegram.org",
        "domains": [
            "telegram.org", "t.me", "tdesktop.com", "telegra.ph", "telesco.pe"
        ],
    },
    {
        "id": "chatgpt",
        "name": "ChatGPT / OpenAI",
        "category": "Messaging & AI",
        "monogram": "AI",
        "color": "#10a37f",
        "primary_domain": "chatgpt.com",
        "domains": [
            "openai.com", "chatgpt.com", "oaistatic.com", "oaiusercontent.com"
        ],
    },

    # ---- Additional Social Media ----
    {
        "id": "linkedin",
        "name": "LinkedIn",
        "category": "Social Media",
        "monogram": "in",
        "color": "#0a66c2",
        "primary_domain": "linkedin.com",
        "domains": ["linkedin.com", "licdn.com", "lnkd.in"],
    },
    {
        "id": "threads",
        "name": "Threads",
        "category": "Social Media",
        "monogram": "TH",
        "color": "#111111",
        "primary_domain": "threads.net",
        "domains": ["threads.net", "threads.com"],
    },
    {
        "id": "bluesky",
        "name": "Bluesky",
        "category": "Social Media",
        "monogram": "BS",
        "color": "#1185fe",
        "primary_domain": "bsky.app",
        "domains": ["bsky.app", "bsky.social", "bsky.network", "bsky.chat"],
    },
    {
        "id": "mastodon_instances",
        "name": "Mastodon (Selected Instances)",
        "category": "Social Media",
        "monogram": "MA",
        "color": "#6364ff",
        "primary_domain": "mastodon.social",
        "domains": ["mastodon.social", "mastodon.online", "mastodon.cloud", "mastodon.world", "joinmastodon.org"],
    },

    # ---- Additional Streaming & Video ----
    {
        "id": "primevideo",
        "name": "Prime Video",
        "category": "Streaming",
        "monogram": "PV",
        "color": "#00a8e1",
        "primary_domain": "primevideo.com",
        "domains": ["primevideo.com", "amazonvideo.com", "aiv-cdn.net", "atv-ps.amazon.com"],
    },
    {
        "id": "max",
        "name": "Max",
        "category": "Streaming",
        "monogram": "MX",
        "color": "#5822b4",
        "primary_domain": "max.com",
        "domains": ["max.com", "hbomax.com", "hbomaxcdn.com", "maxgo.com"],
    },
    {
        "id": "appletv",
        "name": "Apple TV+",
        "category": "Streaming",
        "monogram": "TV+",
        "color": "#555555",
        "primary_domain": "tv.apple.com",
        "domains": ["tv.apple.com", "play-edge.itunes.apple.com"],
    },
    {
        "id": "paramountplus",
        "name": "Paramount+",
        "category": "Streaming",
        "monogram": "P+",
        "color": "#0064ff",
        "primary_domain": "paramountplus.com",
        "domains": ["paramountplus.com", "cbsaavideo.com", "pplusstatic.com", "cbsi.com"],
    },
    {
        "id": "peacock",
        "name": "Peacock",
        "category": "Streaming",
        "monogram": "PK",
        "color": "#000000",
        "primary_domain": "peacocktv.com",
        "domains": ["peacocktv.com", "peacock.com", "peacockcdn.com"],
    },
    {
        "id": "spotify",
        "name": "Spotify",
        "category": "Streaming",
        "monogram": "SP",
        "color": "#1db954",
        "primary_domain": "spotify.com",
        "domains": ["spotify.com", "spotifycdn.com", "spotify.net", "scdn.co"],
    },

    # ---- Additional Gaming ----
    {
        "id": "nintendo",
        "name": "Nintendo",
        "category": "Gaming",
        "monogram": "N",
        "color": "#e60012",
        "primary_domain": "nintendo.com",
        "domains": ["nintendo.com", "nintendo.net", "nintendo.co.jp", "nintendo-europe.com"],
    },
    {
        "id": "ea",
        "name": "EA / EA Sports",
        "category": "Gaming",
        "monogram": "EA",
        "color": "#ff4747",
        "primary_domain": "ea.com",
        "domains": ["ea.com", "easports.com", "origin.com", "eaassets-a.akamaihd.net"],
    },
    {
        "id": "battlenet",
        "name": "Battle.net / Blizzard",
        "category": "Gaming",
        "monogram": "BN",
        "color": "#00aeff",
        "primary_domain": "battle.net",
        "domains": ["battle.net", "blizzard.com", "blizzard.net", "blz-contentstack.com", "blzstatic.cn"],
    },
    {
        "id": "riotgames",
        "name": "Riot Games",
        "category": "Gaming",
        "monogram": "RG",
        "color": "#d32936",
        "primary_domain": "riotgames.com",
        "domains": ["riotgames.com", "leagueoflegends.com", "valorant.com", "pvp.net", "riotcdn.net"],
    },
    {
        "id": "minecraft",
        "name": "Minecraft",
        "category": "Gaming",
        "monogram": "MC",
        "color": "#62a43a",
        "primary_domain": "minecraft.net",
        "domains": ["minecraft.net", "minecraftservices.com", "minecraftprod.com", "mojang.com"],
    },

    # ---- Additional Messaging & AI ----
    {
        "id": "signal",
        "name": "Signal",
        "category": "Messaging & AI",
        "monogram": "SG",
        "color": "#3a76f0",
        "primary_domain": "signal.org",
        "domains": ["signal.org", "signal.art", "signal.group", "signal.link", "whispersystems.org"],
    },
    {
        "id": "zoom",
        "name": "Zoom",
        "category": "Messaging & AI",
        "monogram": "ZM",
        "color": "#2d8cff",
        "primary_domain": "zoom.us",
        "domains": ["zoom.us", "zoom.com", "zoomcdn.net", "zoomgov.com", "zoomcloudmeeting.com"],
    },
    {
        "id": "slack",
        "name": "Slack",
        "category": "Messaging & AI",
        "monogram": "SL",
        "color": "#611f69",
        "primary_domain": "slack.com",
        "domains": ["slack.com", "slack-edge.com", "slack-files.com", "slack-imgs.com", "slack-core.com", "slack-msgs.com"],
    },
    {
        "id": "microsoft_teams",
        "name": "Microsoft Teams",
        "category": "Messaging & AI",
        "monogram": "MT",
        "color": "#6264a7",
        "primary_domain": "teams.microsoft.com",
        "domains": ["teams.microsoft.com", "teams.live.com", "teams.cdn.office.net"],
    },
    {
        "id": "claude",
        "name": "Claude / Anthropic",
        "category": "Messaging & AI",
        "monogram": "CL",
        "color": "#d97757",
        "primary_domain": "claude.ai",
        "domains": ["claude.ai", "anthropic.com", "anthropicusercontent.com"],
    },
    {
        "id": "gemini",
        "name": "Google Gemini",
        "category": "Messaging & AI",
        "monogram": "GE",
        "color": "#4285f4",
        "primary_domain": "gemini.google.com",
        "domains": ["gemini.google.com", "bard.google.com", "generativelanguage.googleapis.com"],
    },
    {
        "id": "copilot",
        "name": "Microsoft Copilot",
        "category": "Messaging & AI",
        "monogram": "CP",
        "color": "#0a7cff",
        "primary_domain": "copilot.microsoft.com",
        "domains": ["copilot.microsoft.com", "copilot.live.com"],
    },

    # ---- Shopping ----
    {
        "id": "amazon_shopping",
        "name": "Amazon Shopping",
        "category": "Shopping",
        "monogram": "AM",
        "color": "#ff9900",
        "primary_domain": "amazon.com",
        "domains": ["amazon.com", "amzn.to", "ssl-images-amazon.com", "media-amazon.com"],
    },
    {
        "id": "ebay",
        "name": "eBay",
        "category": "Shopping",
        "monogram": "eB",
        "color": "#3665f3",
        "primary_domain": "ebay.com",
        "domains": ["ebay.com", "ebaystatic.com", "ebayimg.com", "ebay.co.uk"],
    },
    {
        "id": "etsy",
        "name": "Etsy",
        "category": "Shopping",
        "monogram": "ET",
        "color": "#f1641e",
        "primary_domain": "etsy.com",
        "domains": ["etsy.com", "etsystatic.com", "etsycdn.com"],
    },

    # ---- Cloud & Productivity ----
    {
        "id": "icloud",
        "name": "iCloud",
        "category": "Cloud & Productivity",
        "monogram": "iC",
        "color": "#3693f3",
        "primary_domain": "icloud.com",
        "domains": ["icloud.com", "icloud-content.com", "icloud-cdn.com"],
    },
    {
        "id": "google_drive",
        "name": "Google Drive",
        "category": "Cloud & Productivity",
        "monogram": "GD",
        "color": "#34a853",
        "primary_domain": "drive.google.com",
        "domains": ["drive.google.com", "drive.usercontent.google.com", "drive.googleusercontent.com"],
    },
    {
        "id": "onedrive",
        "name": "OneDrive",
        "category": "Cloud & Productivity",
        "monogram": "OD",
        "color": "#0078d4",
        "primary_domain": "onedrive.live.com",
        "domains": ["onedrive.live.com", "onedrive.com", "1drv.ms", "storage.live.com"],
    },
    {
        "id": "dropbox",
        "name": "Dropbox",
        "category": "Cloud & Productivity",
        "monogram": "DB",
        "color": "#0061ff",
        "primary_domain": "dropbox.com",
        "domains": ["dropbox.com", "dropboxapi.com", "dropboxusercontent.com", "dropboxstatic.com"],
    },
]

SERVICES_BY_ID = {s["id"]: s for s in SERVICE_CATALOG}


def get_service_catalog_public():
    """Returns catalog metadata (including primary_domain for brand favicons) for the frontend UI."""
    return [
        {
            "id": s["id"],
            "name": s["name"],
            "category": s["category"],
            "monogram": s["monogram"],
            "color": s["color"],
            "primary_domain": s.get("primary_domain") or s["domains"][0],
            "domains": s["domains"],
            "domain_count": len(s["domains"]),
        }
        for s in SERVICE_CATALOG
    ]
