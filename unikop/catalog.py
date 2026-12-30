"""Built-in lists: ready-made rule sets from three community projects, kept up to date by unikop.

    forkop        github.com/ushan0v/forkop-lists — what Forkop offers as «Встроенные списки»;
                  ids without a prefix (the config format of earlier versions)
    itdog         github.com/itdoginfo/allow-domains — the lists podkop uses: Russia inside/outside,
                  Ukraine, categories and services, with podkop's IPv4 subnet lists where it has them
    runetfreedom  github.com/runetfreedom/russia-v2ray-rules-dat — geosite/geoip in sing-box format,
                  rebuilt several times a day from the RKN registry and re:filter

A list is one or more files: a domain .srs and, for some, a subnet list (.srs or plain text). Every
file is downloaded by unikop itself (core.refresh_rule_sets), on the settings' update interval, through
the «download lists through section» if one is set; a failed download keeps the previous file.
"""
from .i18n import tr

FORKOP = "https://github.com/ushan0v/forkop-lists/releases/latest/download"
ITDOG = "https://github.com/itdoginfo/allow-domains/releases/latest/download"
ITDOG_SUBNETS = "https://raw.githubusercontent.com/itdoginfo/allow-domains/main/Subnets/IPv4"
RUNETFREEDOM = "https://raw.githubusercontent.com/runetfreedom/russia-v2ray-rules-dat/release/sing-box"

SOURCES = {
    "forkop": {"title": "forkop-lists", "url": "https://github.com/ushan0v/forkop-lists",
               "note": "Списки Forkop: RU Blocked по РКН и геоблокам, сервисы, хостинги"},
    "itdog": {"title": "itdoginfo (podkop)", "url": "https://github.com/itdoginfo/allow-domains",
              "note": "Списки podkop: Russia inside/outside, Украина, категории, сервисы с подсетями"},
    "runetfreedom": {"title": "runetfreedom", "url": "https://github.com/runetfreedom/russia-v2ray-rules-dat",
                     "note": "Реестр РКН и re:filter, geosite и geoip; обновляется несколько раз в день"},
}

GROUPS = ("Сборные списки", "Сервисы", "Хостинги и CDN", "Реклама и трекеры")

# id: (source, group, title, note, files, parts)
#   files: [(key suffix, url, with_ips)]; parts: ids this list already holds (offered greyed out)
LISTS = {}


def _add(source, group, lid, title, note, files, parts=()):
    LISTS[lid] = {"source": source, "group": group, "title": title, "note": note, "files": files,
                  "parts": frozenset(parts)}


# ---------------------------------------------------------------- forkop-lists
for _id, _group, _title, _note in (
        ("ru_blocked_all", 0, "RU Blocked (All)", "всё из RKN и Geo, около 75 тысяч доменов"),
        ("ru_blocked_rkn", 0, "RU Blocked (RKN)", "то, что блокирует или замедляет РКН"),
        ("ru_blocked_geo", 0, "RU Blocked (Geo)", "сервисы, которые сами закрыли доступ из России"),
        ("ru_only", 0, "RU Only", "российские сервисы, которые не работают через VPN"),
        ("ua_blocked", 0, "UA Blocked", "сайты, заблокированные в Украине"),
        ("ai", 0, "AI", "ChatGPT, Claude, Gemini, Grok, Perplexity, Copilot, Cursor и другие"),
        ("chatgpt", 1, "ChatGPT", ""), ("claude", 1, "Claude", ""), ("gemini", 1, "Gemini", "Gemini, AI Studio, NotebookLM"),
        ("cloudflare", 2, "Cloudflare", "все адреса Cloudflare и сайты за ним, российские тоже"),
        ("digitalocean", 2, "DigitalOcean", ""), ("hetzner", 2, "Hetzner", ""), ("ovh", 2, "OVH", ""),
        ("discord", 1, "Discord", "вместе с голосовыми серверами"), ("facebook", 1, "Facebook", "Facebook и Messenger"),
        ("instagram", 1, "Instagram", "Instagram и Threads"), ("whatsapp", 1, "WhatsApp", "с подсетями звонков Meta"),
        ("telegram", 1, "Telegram", ""), ("x", 1, "X (Twitter)", ""), ("youtube", 1, "YouTube", ""), ("tiktok", 1, "TikTok", ""),
        ("twitch", 1, "Twitch", ""), ("spotify", 1, "Spotify", ""), ("github", 1, "GitHub", ""), ("google_play", 1, "Google Play", ""),
        ("roblox", 1, "Roblox", ""), ("supercell", 1, "Supercell", "Brawl Stars, Clash of Clans и другие"),
        ("ads", 3, "Ads", "реклама и трекеры HaGeZi Pro, для секции с действием «Блокировать»")):
    _add("forkop", GROUPS[_group], _id, _title, _note, [("", "%s/%s.srs" % (FORKOP, _id.replace("_", "-")), True)])
# Already inside RU Blocked: Forkop refuses them next to it in one section.
_RKN = {"youtube", "discord", "facebook", "instagram", "x", "telegram", "whatsapp", "roblox"}
_GEO = {"chatgpt", "claude", "gemini", "spotify", "supercell", "tiktok"}
LISTS["ru_blocked_rkn"]["parts"] = frozenset(_RKN)
LISTS["ru_blocked_geo"]["parts"] = frozenset(_GEO)
LISTS["ru_blocked_all"]["parts"] = frozenset(_RKN | _GEO | {"ru_blocked_rkn", "ru_blocked_geo"})

# ---------------------------------------------------------------- itdoginfo/allow-domains (podkop)
# podkop adds these IPv4 subnet lists next to the domain list of the same service.
_ITDOG_SUBNETS = {"twitter", "meta", "discord", "roblox", "telegram", "cloudflare", "hetzner", "ovh",
                  "digitalocean", "cloudfront", "google_meet"}
for _tag, _group, _title, _note in (
        ("russia_inside", 0, "Russia inside", "заблокированное в России и сервисы, которые сами закрыли доступ, — главный список podkop"),
        ("russia_outside", 0, "Russia outside", "российские сервисы, открытые только из России, — для тех, кто за границей"),
        ("ukraine_inside", 0, "Ukraine", "сайты, заблокированные в Украине"),
        ("geoblock", 0, "Geo Block", "сервисы, которые сами закрыли доступ из России"),
        ("block", 0, "Block", "заблокированное РКН"),
        ("news", 0, "News", "новостные сайты"), ("anime", 0, "Anime", ""), ("porn", 0, "Porn", ""),
        ("hodca", 2, "H.O.D.C.A", "Hetzner, OVH, DigitalOcean, Cloudflare, AWS и Akamai — домены"),
        ("youtube", 1, "YouTube", ""), ("discord", 1, "Discord", "домены и подсети голосовых серверов"),
        ("meta", 1, "Meta", "Facebook, Instagram, WhatsApp — домены и подсети"),
        ("twitter", 1, "Twitter (X)", "домены и подсети"), ("telegram", 1, "Telegram", "домены и подсети"),
        ("tiktok", 1, "TikTok", ""), ("hdrezka", 1, "HDRezka", ""), ("google_ai", 1, "Google AI", "Gemini, AI Studio, NotebookLM"),
        ("google_play", 1, "Google Play", ""), ("google_meet", 1, "Google Meet", "домены и подсети"),
        ("roblox", 1, "Roblox", "домены и подсети"),
        ("cloudflare", 2, "Cloudflare", "домены и подсети"), ("cloudfront", 2, "CloudFront", "подсети Amazon CloudFront"),
        ("hetzner", 2, "Hetzner", "домены и подсети"), ("ovh", 2, "OVH", "домены и подсети"),
        ("digitalocean", 2, "DigitalOcean", "домены и подсети")):
    _files = [("", "%s/%s.srs" % (ITDOG, _tag), True)]
    if _tag in _ITDOG_SUBNETS:
        _files.append(("-ip", "%s/%s.lst" % (ITDOG_SUBNETS, _tag), True))
    _add("itdog", GROUPS[_group], "itdog:" + _tag, _title, _note, _files)
# What Russia inside is made of (its README); podkop allows only the others next to it. Meta, Twitter
# and Discord are in it as domains only, so their lists still add subnets.
LISTS["itdog:russia_inside"]["parts"] = frozenset("itdog:" + t for t in (
    "geoblock", "block", "news", "anime", "porn", "youtube", "tiktok", "hdrezka"))


# ---------------------------------------------------------------- runetfreedom
def _rf(kind, name):
    return "%s/rule-set-%s/%s-%s.srs" % (RUNETFREEDOM, kind, kind, name.replace("!", "%21"))


for _id, _group, _title, _note, _site, _ip in (
        ("ru-blocked", 0, "RU Blocked", "реестр РКН и re:filter: домены и подсети", "ru-blocked", "ru-blocked"),
        ("ru-blocked-all", 0, "RU Blocked (All)", "все известные блокировки, около 12 МБ — тяжёлый для роутера", "ru-blocked-all", None),
        ("ru-available-only-inside", 0, "RU Inside Only", "российские сервисы, открытые только из России, — для тех, кто за границей", "ru-available-only-inside", None),
        ("category-ru", 0, "Российские сайты", "домены в зонах .ru, .рф и известные российские сервисы — например, для секции «напрямую»", "category-ru", None),
        ("category-gov-ru", 0, "Госсайты России", "Госуслуги, ФНС и другие", "category-gov-ru", None),
        ("ru-whitelist", 0, "Российские подсети", "адреса российских сетей (geoip ru-whitelist)", None, "ru-whitelist"),
        ("category-ai", 1, "AI", "ChatGPT, Claude, Gemini, Copilot и другие (category-ai-!cn)", "category-ai-!cn", None),
        ("openai", 1, "ChatGPT (OpenAI)", "", "openai", None), ("anthropic", 1, "Claude (Anthropic)", "", "anthropic", None),
        ("google-gemini", 1, "Gemini", "", "google-gemini", None),
        ("youtube", 1, "YouTube", "", "youtube", None), ("telegram", 1, "Telegram", "домены и подсети", "telegram", "telegram"),
        ("discord", 1, "Discord", "", "discord", None), ("twitter", 1, "X (Twitter)", "домены и подсети", "twitter", "twitter"),
        ("facebook", 1, "Facebook", "домены и подсети", "facebook", "facebook"), ("instagram", 1, "Instagram", "", "instagram", None),
        ("whatsapp", 1, "WhatsApp", "", "whatsapp", None), ("tiktok", 1, "TikTok", "", "tiktok", None),
        ("netflix", 1, "Netflix", "домены и подсети", "netflix", "netflix"), ("spotify", 1, "Spotify", "", "spotify", None),
        ("category-ads-all", 3, "Реклама", "category-ads-all, около 2 МБ — для секции с действием «Блокировать»", "category-ads-all", None),
        ("win-spy", 3, "Телеметрия Windows", "для секции с действием «Блокировать»", "win-spy", None),
        ("category-porn", 3, "Porn", "", "category-porn", None)):
    _files = []
    if _site:
        _files.append(("", _rf("geosite", _site), True))
    if _ip:
        _files.append(("-ip" if _site else "", _rf("geoip", _ip), True))
    _add("runetfreedom", GROUPS[_group], "rf:" + _id, _title, _note, _files)
LISTS["rf:ru-blocked-all"]["parts"] = frozenset()


def key(lid):
    """The file name stem of a list: forkop ids keep the name earlier versions used."""
    return "list-" + lid.replace(":", "-")


def files(lid):
    """[(file key, url, with_ips)] of a list."""
    return [(key(lid) + suffix, url, ips) for suffix, url, ips in LISTS[lid]["files"]]


def title(lid):
    item = LISTS.get(lid)
    if not item:
        return lid
    name = tr(item["title"])  # 0.8.1: five of them are in Russian, and stood so in the messages of an English panel
    return name if item["source"] == "forkop" else "%s · %s" % (name, SOURCES[item["source"]]["title"])


def of_key(file_key):
    """The list a downloaded file belongs to, or None."""
    for lid in LISTS:
        if any(k == file_key for k, _, _ in files(lid)):
            return lid
    return None
