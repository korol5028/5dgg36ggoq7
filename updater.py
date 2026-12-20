"""Happ-подписка: 20 мульти-прокси (all auto, LTE auto, страны), как в ручном шаблоне Kopol-vpn.txt."""
import base64
import json
import re
import socket
from concurrent.futures import ThreadPoolExecutor
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from itertools import zip_longest
from pathlib import Path

ROOT = Path(__file__).parent
CFG = json.loads((ROOT / "config.json").read_text(encoding="utf-8"))
OUT = ROOT / "output"
SCHEMES = ("vless://", "vmess://", "trojan://", "ss://", "hysteria2://", "hy2://", "tuic://")
FLAG_RE = re.compile(r"[\U0001F1E6-\U0001F1FF]{2}")
TEST_URL = "http://www.gstatic.com/generate_204"
INTERVAL = 300  # сек, как часто Happ перепроверяет задержку
AUTO_MAX = CFG.get("max_per_group", 100)


def b64decode(s: str) -> str:
    s = s.strip().replace("-", "+").replace("_", "/")
    return base64.b64decode(s + "=" * (-len(s) % 4)).decode("utf-8", "ignore")

def xray_links(data) -> list[str]:
    """Подписка в виде JSON-массива конфигов Xray -> обычные ссылки (имя из remarks)."""
    if isinstance(data, dict):
        data = [data]
    q = urllib.parse.quote
    links = []
    for cfg in data:
        name = q(str(cfg.get("remarks", "")))
        for ob in cfg.get("outbounds", []):
            proto = ob.get("protocol")
            st = ob.get("streamSettings", {}) or {}
            net = {"raw": "tcp"}.get(st.get("network", "tcp"), st.get("network", "tcp"))
            sec = st.get("security", "none")
            par = {}
            try:
                if proto == "vless":
                    v = ob["settings"]["vnext"][0]
                    u = v["users"][0]
                    host, port, cred = v["address"], v["port"], u["id"]
                    par["encryption"] = u.get("encryption", "none")
                    if u.get("flow"):
                        par["flow"] = u["flow"]
                elif proto == "trojan":
                    v = ob["settings"]["servers"][0]
                    host, port, cred = v["address"], v["port"], v["password"]
                elif proto == "shadowsocks":
                    v = ob["settings"]["servers"][0]
                    raw = base64.b64encode(f'{v["method"]}:{v["password"]}'.encode()).decode()
                    links.append(f'ss://{raw}@{v["address"]}:{v["port"]}#{name}')
                    continue
                elif proto == "hysteria":
                    v = ob["settings"]
                    t = st.get("tlsSettings", {})
                    auth = st.get("hysteriaSettings", {}).get("auth", "")
                    par = {"sni": t.get("serverName", ""), "alpn": ",".join(t.get("alpn", ["h3"]))}
                    for m in st.get("hysteriaSettings", {}).get("udpmask", []):
                        if m.get("type") == "salamander":
                            par["obfs"] = "salamander"
                            par["obfs-password"] = m.get("settings", {}).get("password", "")
                    qs = urllib.parse.urlencode({k: x for k, x in par.items() if x})
                    links.append(f'hysteria2://{q(auth, safe="")}@{v["address"]}:{v["port"]}?{qs}#{name}')
                    continue
                else:
                    continue
            except (KeyError, IndexError, TypeError):
                continue
            par["type"] = net
            par["security"] = sec
            if sec == "tls":
                t = st.get("tlsSettings", {})
                par.update(sni=t.get("serverName", ""), fp=t.get("fingerprint", ""),
                           alpn=",".join(a.strip() for a in t.get("alpn", [])))
            elif sec == "reality":
                r = st.get("realitySettings", {})
                par.update(sni=r.get("serverName", ""), fp=r.get("fingerprint", ""),
                           pbk=r.get("publicKey", ""), sid=r.get("shortId", ""), spx=r.get("spiderX", ""))
            if net == "ws":
                w = st.get("wsSettings", {})
                par.update(path=w.get("path", "/"), host=(w.get("headers") or {}).get("Host", ""))
            elif net == "grpc":
                par["serviceName"] = st.get("grpcSettings", {}).get("serviceName", "")
            elif net == "xhttp":
                x = st.get("xhttpSettings", {})
                par.update(path=x.get("path", "/"), host=x.get("host", ""), mode=x.get("mode", ""))
                if x.get("extra"):
                    par["extra"] = json.dumps(x["extra"], separators=(",", ":"))
            qs = urllib.parse.urlencode({k: x for k, x in par.items() if x != ""})
            links.append(f"{proto}://{q(str(cred), safe='')}@{host}:{port}?{qs}#{name}")
    return links

def fetch(url: str) -> list[str]:
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
    with urllib.request.urlopen(req, timeout=30) as r:
        text = r.read().decode("utf-8", "ignore").strip()
    if text[:1] in "[{":  # подписка в виде JSON-конфигов Xray
        try:
            return xray_links(json.loads(text))
        except Exception:
            return []
    if "://" not in text:  # подписка в base64
        text = b64decode(text)
    return [l.strip() for l in text.splitlines() if l.strip().startswith(SCHEMES)]

def get_name(link: str) -> str:
    if link.startswith("vmess://"):
        try:
            return json.loads(b64decode(link[8:])).get("ps", "")
        except Exception:
            return ""
    return urllib.parse.unquote(link.partition("#")[2])

def dedupe_key(link: str) -> str:
    if link.startswith("vmess://"):
        try:
            d = json.loads(b64decode(link[8:]))
            return f"vmess|{d.get('add')}|{d.get('port')}|{d.get('id')}"
        except Exception:
            pass
    return link.partition("#")[0]

def to_xray(link: str, tag: str):
    """vless:// и trojan:// -> outbound для Xray. Остальное пропускаем."""
    scheme = link.split("://", 1)[0]
    if scheme not in ("vless", "trojan", "hysteria2", "hy2"):
        return None
    u = urllib.parse.urlparse(link)
    q = {k: v[0] for k, v in urllib.parse.parse_qs(u.query).items()}
    if not (u.hostname and u.port and u.username):
        return None
    if scheme in ("hysteria2", "hy2"):
        hs = {"version": 2, "auth": urllib.parse.unquote(u.username)}
        if q.get("obfs") == "salamander":
            hs["udpmask"] = [{"type": "salamander", "settings": {"password": q.get("obfs-password", "")}}]
        return {"tag": tag, "protocol": "hysteria",
                "settings": {"address": u.hostname, "port": u.port, "version": 2},
                "streamSettings": {"network": "hysteria", "security": "tls", "hysteriaSettings": hs,
                                   "tlsSettings": {"serverName": q.get("sni", u.hostname),
                                                   "alpn": q.get("alpn", "h3").split(",")}}}
    net = q.get("type", "tcp")
    if net not in ("tcp", "ws", "grpc", "xhttp"):
        return None
    secret = urllib.parse.unquote(u.username)
    if scheme == "vless":
        user = {"id": secret, "encryption": q.get("encryption", "none")}
        if q.get("flow"):
            user["flow"] = q["flow"]
        settings = {"vnext": [{"address": u.hostname, "port": u.port, "users": [user]}]}
    else:
        settings = {"servers": [{"address": u.hostname, "port": u.port, "password": secret}]}
    sec = q.get("security", "tls" if scheme == "trojan" else "none")
    ss = {"network": net, "security": sec if sec in ("tls", "reality") else "none"}
    if sec == "tls":
        ss["tlsSettings"] = {"serverName": q.get("sni", u.hostname),
                             "fingerprint": q.get("fp", "chrome")}
        if q.get("alpn"):
            ss["tlsSettings"]["alpn"] = q["alpn"].split(",")
    elif sec == "reality":
        ss["realitySettings"] = {"serverName": q.get("sni", ""), "fingerprint": q.get("fp", "chrome"),
                                 "publicKey": q.get("pbk", ""), "shortId": q.get("sid", ""),
                                 "spiderX": urllib.parse.unquote(q.get("spx", ""))}
    if net == "ws":
        ss["wsSettings"] = {"path": urllib.parse.unquote(q.get("path", "/")),
                            "headers": {"Host": q.get("host", "")}}
    elif net == "grpc":
        ss["grpcSettings"] = {"serviceName": q.get("serviceName", "")}
    elif net == "xhttp":
        xs = {"path": urllib.parse.unquote(q.get("path", "/")), "host": q.get("host", "")}
        if q.get("mode"):
            xs["mode"] = q["mode"]
        if q.get("extra"):
            try:
                xs["extra"] = json.loads(q["extra"])
            except ValueError:
                pass
        ss["xhttpSettings"] = xs
    return {"tag": tag, "protocol": scheme, "settings": settings, "streamSettings": ss}

def _auto_config(title: str, items: list) -> dict:
    """items: [(name, outbound)] -> готовый конфиг Happ/Xray: балансировщик leastPing,
    российские сайты напрямую (как в ручной подписке), DNS и fakedns."""
    obs = [dict(o, tag=f"srv-{i}") for i, (_, o) in enumerate(items)]
    direct = CFG.get("direct_domains", [])
    ru_dns = ["geosite:private", "geosite:category-ru"] + direct
    rules = [
        {"type": "field", "ip": ["94.140.14.14"], "port": "443", "balancerTag": "auto"},
        {"type": "field", "ip": ["77.88.8.8"], "port": "443", "outboundTag": "direct"},
        {"type": "field", "domain": ["geosite:telegram"], "balancerTag": "auto"},
        {"type": "field", "protocol": ["bittorrent"], "outboundTag": "direct"},
        {"type": "field", "domain": ru_dns, "outboundTag": "direct"},
        {"type": "field", "ip": ["geoip:private", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
                                 "169.254.0.0/16", "224.0.0.0/4", "255.255.255.255"],
         "outboundTag": "direct"},
        {"type": "field", "network": "tcp,udp", "balancerTag": "auto"},
    ]
    return {
        "remarks": title,
        "log": {"loglevel": "warning"},
        "dns": {
            "hosts": {"dns.adguard-dns.com": "94.140.14.14", "77.88.8.8": "77.88.8.8",
                      "domain:googleapis.cn": "googleapis.com"},
            "queryStrategy": "UseIP",
            "servers": [
                "https://dns.adguard-dns.com/dns-query",
                {"address": "https://dns.adguard-dns.com/dns-query", "domains": ["geosite:telegram"]},
                {"address": "https://77.88.8.8/dns-query", "domains": ru_dns},
            ],
        },
        "fakedns": [{"ipPool": "198.18.0.0/15", "poolSize": 10000}],
        "inbounds": [{"tag": "socks", "listen": "127.0.0.1", "port": 10808, "protocol": "socks",
                      "settings": {"auth": "noauth", "udp": True, "userLevel": 8},
                      "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic", "fakedns"]}}],
        "outbounds": obs + [{"tag": "direct", "protocol": "freedom"},
                            {"tag": "block", "protocol": "blackhole"}],
        "observatory": {"subjectSelector": ["srv-"], "probeUrl": TEST_URL,
                        "probeInterval": f"{INTERVAL // 60}m", "enableConcurrency": True},
        "routing": {"domainStrategy": "AsIs",
                    "balancers": [{"tag": "auto", "selector": ["srv-"],
                                   "strategy": {"type": "leastPing"}, "fallbackTag": "srv-0"}],
                    "rules": rules},
        "policy": {"levels": {"8": {"connIdle": 300, "downlinkOnly": 1, "handshake": 4, "uplinkOnly": 1}},
                   "system": {"statsOutboundUplink": True, "statsOutboundDownlink": True}},
        "stats": {},
    }


def is_lte(name: str) -> bool:
    return any(re.search(p, name, re.IGNORECASE) for p in CFG["lte_patterns"])


_RU_DOMAINS = [d.split(":", 1)[1] for d in CFG["direct_domains"] if d.startswith(("domain:", "full:"))]


def ru_sni(ob: dict) -> bool:
    """Сервер маскируется под российский сайт из белого списка (yandex, vk, rutube и т.д.)."""
    ss = ob.get("streamSettings", {})
    host = (ss.get("realitySettings", {}).get("serverName")
            or ss.get("tlsSettings", {}).get("serverName") or "").lower()
    if not host:
        return False
    return "white" in host or any(host == d or host.endswith("." + d) for d in _RU_DOMAINS)


def country_of(name: str):
    m = FLAG_RE.search(name)
    return "".join(chr(ord(c) - 0x1F1E6 + 65) for c in m.group()) if m else None


def _endpoint(ob: dict):
    st = ob.get("settings", {})
    try:
        if ob["protocol"] == "vless":
            v = st["vnext"][0]
        elif ob["protocol"] == "trojan":
            v = st["servers"][0]
        else:
            return None  # hysteria — это UDP, по TCP не проверить
        return v["address"], int(v["port"])
    except (KeyError, IndexError, ValueError, TypeError):
        return None


def _tcp_ok(ep) -> bool:
    try:
        with socket.create_connection(ep, timeout=3):
            return True
    except OSError:
        return False


def sort_alive(pairs: list):
    """Живые по TCP серверы ставим первыми (первый становится запасным в автовыборе); мёртвые в конец."""
    if not CFG.get("check_alive", True) or not pairs:
        return pairs, "проверка TCP отключена"
    eps = [_endpoint(p[1]) for p in pairs]
    uniq = list({e for e in eps if e})
    with ThreadPoolExecutor(64) as ex:
        res = dict(zip(uniq, ex.map(_tcp_ok, uniq)))
    rank = lambda i: 1 if eps[i] is None else (0 if res[eps[i]] else 2)
    order = sorted(range(len(pairs)), key=rank)  # сортировка устойчивая
    alive = sum(1 for i in range(len(pairs)) if rank(i) == 0)
    if CFG.get("drop_dead", False):
        order = [i for i in order if rank(i) != 2]
    stats = f"отвечают по TCP: {alive} из {len(pairs)} (hysteria/UDP не проверяются)"
    return [pairs[i] for i in order], stats


def main() -> None:
    pairs, seen, report = [], set(), []  # pairs: (имя, outbound, номер источника, LTE)
    for si, url in enumerate(CFG["sources"]):
        if not url:
            continue
        try:
            links = fetch(url)
            print(f"OK   {len(links):5d}  {url}")
            report.append(f"OK   {len(links):5d}  {url}")
        except Exception as e:
            print(f"FAIL {url}: {e}")
            report.append(f"FAIL {url}: {e}")
            continue
        for link in links:
            k = dedupe_key(link)
            if k in seen:
                continue
            seen.add(k)
            try:
                ob = to_xray(link, "srv")
            except Exception:
                ob = None
            if ob:
                nm = get_name(link)
                pairs.append((nm, ob, si, is_lte(nm) or ru_sni(ob)))

    if not pairs:  # всё упало — не затираем старый файл
        print("Нет серверов, выход без изменений")
        return

    pairs, alive_stats = sort_alive(pairs)

    def mix(items):  # по кругу берём серверы из разных источников
        buckets = {}
        for n, o, si, _ in items:
            buckets.setdefault(si, []).append((n, o))
        return [x for row in zip_longest(*buckets.values()) for x in row if x]

    pick = lambda items: mix(items)[:AUTO_MAX]

    suffix = CFG.get("name_suffix", "")
    title = lambda t: f"{t} {suffix}".strip()

    base = mix(pairs)[:CFG.get("all_max") or None]  # общий набор серверов для всех записей
    entries = [(title(CFG["all_name"]), base)]  # (название, свои серверы записи)
    lte = [p for p in pairs if p[3]]
    if lte:
        entries.append((title(CFG["lte_name"]), mix(lte)))
        n = CFG.get("lte_groups", 0)  # LTE делим на n отдельных мульти-прокси
        mixed = mix(lte)
        for i in range(n):
            part = mixed[i::n]
            if part:
                entries.append((title(CFG.get("lte_group_name", "🇪🇺LTE {n}").format(n=i + 1)), part))

    groups = {}
    for p in pairs:
        code = None if p[3] else country_of(p[0])
        if code:
            groups.setdefault(code, []).append(p)
    free = max(CFG.get("max_entries", 20) - len(entries), 0)
    for code, items in sorted(groups.items(), key=lambda kv: -len(kv[1]))[:free]:
        flag = "".join(chr(0x1F1E6 + ord(c) - 65) for c in code)
        nm = CFG.get("country_name", "{flag} {country}").format(flag=flag, country=CFG["countries"].get(code, code))
        entries.append((title(nm), mix(items)))

    configs = []
    for name, own in entries:
        if CFG.get("same_auto", True):
            # везде один и тот же набор серверов; первым стоит свой сервер записи,
            # поэтому в Happ у записей разные подписи (тип/протокол первого сервера)
            head = own[0] if CFG.get("own_first_server", True) else base[0]
            items = [head] + [x for x in base if x[1] is not head[1]]
        else:
            items = own[:AUTO_MAX]
        configs.append(_auto_config(name, items))
    all_cfg = configs[0]
    OUT.mkdir(exist_ok=True)
    sig = lambda c: frozenset(json.dumps({k: v for k, v in o.items() if k != "tag"}, sort_keys=True)
                              for o in c["outbounds"])
    same = len({sig(c) for c in configs}) == 1
    (OUT / "report.txt").write_text("\n".join(report + [
        f"обновлено: {datetime.now(timezone.utc):%Y-%m-%d %H:%M} UTC",
        f"уникальных серверов скачано: {len(seen)}",
        f"из них в автовыборе: {len(all_cfg['outbounds']) - 2}",
        alive_stats,
        f"записей в подписке: {len(configs)}",
        f"набор серверов у всех записей одинаковый: {'да' if same else 'НЕТ'}",
    ]), encoding="utf-8")
    (OUT / "happ.json").write_text(json.dumps(configs, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
    print(f"Итого записей: {len(configs)}, в автовыборе серверов: {len(all_cfg['outbounds']) - 2}, всего: {len(pairs)}, из них LTE: {len(lte)}")


if __name__ == "__main__":
    main()
