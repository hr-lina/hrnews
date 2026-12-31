"""공개 뉴스·판례의 제목과 링크를 모아 data.json을 만든다.

설정은 저장소가 아니라 환경변수 HR_CONFIG(GitHub Secrets)에서만 읽는다.
실행 기록은 누구나 볼 수 있으므로 설정 내용, 주소, 제목은 출력하지 않는다.
"""
import csv, email.utils, html, io, json, os, re, sys, time
import urllib.error, urllib.parse, urllib.request, urllib.robotparser
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone

KST = timezone(timedelta(hours=9))
UA = "Mozilla/5.0 (compatible; RSSReader/1.0)"
OUT = "data.json"
KEEP = {"news": 90, "case": 365}          # 보관 일수
FIELDS = {"k", "d", "c", "m", "n", "h", "u", "a", "t"}  # 공개 허용 항목
WAIT = float(os.environ.get("WAIT", "1"))  # 같은 사이트 요청 간격(초)
PII = re.compile(r"\d{6}-?[1-4]\d{6}|01[016789][- .]?\d{3,4}[- .]?\d{4}|[\w.+-]+@[\w-]+\.[\w.]+")
CASE_NO = re.compile(r"\d{4}[가-힣]{1,3}\d{2,7}")
LABOR = re.compile(r"임금|퇴직|해고|징계|근로|노동|산재|산업재해|요양|유족|부당|휴업|파견|수당|정직|전보|지위확인")


class Stop(Exception):
    """안전 점검에 걸려 공개를 멈춘다. 메시지에 설정 내용을 넣지 않는다."""


def log(s):
    print(s, flush=True)


def nz(s):
    return re.sub(r"\s+", "", str(s)).lower()


def split(s):
    return [v.strip() for v in s.split(",") if v.strip()]


# ---------- 설정 ----------
def load_config(text):
    c = {"src": [], "kw": [], "x": [], "ban": []}
    for i, r in enumerate(csv.reader(io.StringIO(text.strip().lstrip("\ufeff"))), 1):
        r = [v.strip() for v in r]
        if not r or not r[0] or r[0].startswith("#"):
            continue
        r += [""] * (6 - len(r))
        if r[0] == "출처" and r[3]:
            c["src"].append({"a": r[1], "type": r[2], "m": r[3], "u": r[4]})
        elif r[0] == "키워드" and r[3]:
            c["kw"].append({"a": r[1], "t": r[2] or r[3], "w": [r[3], *split(r[4])], "n": split(r[5])})
        elif r[0] == "제외" and r[1]:
            c["x"].append(r[1])
        elif r[0] == "차단" and r[1]:
            c["ban"].append(r[1])
        else:
            raise Stop(f"설정 {i}번째 줄의 형식을 확인해 주세요.")
    if not c["ban"]:
        raise Stop("차단 단어가 없습니다. 회사명을 먼저 등록해 주세요.")
    if not c["src"] or not c["kw"]:
        raise Stop("출처나 키워드가 없습니다.")
    shown = " ".join([s["m"] for s in c["src"]] + [k["a"] + " " + k["t"] for k in c["kw"]])
    if any(nz(b) in nz(shown) for b in c["ban"]) or PII.search(shown):
        raise Stop("공개되는 출처·분야·주제 이름에 차단 단어나 개인정보 형식이 있습니다.")
    return c


def banned(c, *texts):
    t = nz(" ".join(texts))
    return any(nz(b) in t for b in c["ban"])


def banned_url(c, u):
    # 짧은 영문 약칭은 주소 속 임의 문자와 겹치므로 4글자 이상만 주소에서 확인
    t = nz(urllib.parse.unquote(u))
    return any(len(nz(b)) >= 4 and nz(b) in t for b in c["ban"])


def classify(c, text):
    t = nz(text)
    if any(nz(x) in t for x in c["x"]):
        return None
    g = [k for k in c["kw"] if any(nz(w) in t for w in k["w"])
         and (not k["n"] or any(nz(w) in t for w in k["n"]))]
    if not g:
        return None
    return list(dict.fromkeys(k["a"] for k in g)), list(dict.fromkeys(k["t"] for k in g))


# ---------- 내려받기 ----------
_robots, _last = {}, {}


def allowed(url):
    p = urllib.parse.urlsplit(url)
    base = f"{p.scheme}://{p.netloc}"
    if base not in _robots:
        rp = urllib.robotparser.RobotFileParser()
        try:
            rp.parse(decode(_open(base + "/robots.txt")[0]).splitlines())
        except Exception:
            rp.allow_all = True
        _robots[base] = rp
    return _robots[base].can_fetch(UA, url)


def _open(url):
    host = urllib.parse.urlsplit(url).netloc
    gap = WAIT - (time.time() - _last.get(host, 0))
    if gap > 0:
        time.sleep(gap)
    q = urllib.request.Request(urllib.parse.quote(url, safe=":/?&=%#+,;@~!$'()*[]"),
                               headers={"User-Agent": UA, "Accept": "*/*", "Accept-Language": "ko"})
    try:
        with urllib.request.urlopen(q, timeout=20) as r:
            return r.read(5_000_000), r.geturl()
    finally:
        _last[host] = time.time()


def get(url):
    if urllib.parse.urlsplit(url).scheme not in ("http", "https"):
        raise ValueError
    if not allowed(url):
        raise PermissionError
    for n in range(2):
        try:
            return _open(url)
        except urllib.error.HTTPError as e:
            if e.code < 500 or n:
                raise
        except (urllib.error.URLError, TimeoutError, ConnectionError):
            if n:
                raise
        time.sleep(3 * WAIT)


def decode(b):
    m = re.search(rb"(?:encoding|charset)\s*=\s*[\"']?([\w-]+)", b[:3000], re.I)
    for e in ([m.group(1).decode()] if m else []) + ["utf-8", "cp949"]:
        e = "cp949" if e.lower() in ("euc-kr", "ks_c_5601-1987", "ksc5601") else e
        try:
            return b.decode(e).lstrip("\ufeff")
        except (UnicodeDecodeError, LookupError):
            pass
    return b.decode("utf-8", "replace")


def clean(s):
    s = html.unescape(re.sub(r"<[^>]+>", " ", html.unescape(s or "")))
    return re.sub(r"\s+", " ", re.sub(r"[\x00-\x1f\x7f\u200b-\u200f\u202a-\u202e]", " ", s)).strip()


def day(s):
    s = (s or "").strip()
    if not s:
        return ""
    try:
        d = email.utils.parsedate_to_datetime(s)
    except (TypeError, ValueError, IndexError):
        d = None
    if d is None:
        try:
            d = datetime.fromisoformat(s.replace("Z", "+00:00"))
        except ValueError:
            m = re.search(r"(\d{4})[.\-/년]\s*(\d{1,2})[.\-/월]\s*(\d{1,2})", s)
            if not m:
                return ""
            try:
                return datetime(*map(int, m.groups())).strftime("%Y.%m.%d")
            except ValueError:
                return ""
    return (d.astimezone(KST) if d.tzinfo else d).strftime("%Y.%m.%d")


# ---------- RSS ----------
def parse_feed(b, base):
    s = decode(b)
    if not re.search(r"<(rss|feed|rdf:RDF)\b", s[:3000], re.I):
        return None
    s = re.sub(r"^\s*<\?xml[^>]*\?>", "", s)
    s = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", s)
    s = re.sub(r"&(?!(?:amp|lt|gt|quot|apos|#\d+|#x[0-9a-fA-F]+);)", "&amp;", s)
    if "<!ENTITY" in s:
        return None
    out = []
    for it in ET.fromstring(s).iter():
        if it.tag.split("}")[-1] not in ("item", "entry"):
            continue
        v = {}
        for ch in it:
            n = ch.tag.split("}")[-1].lower()
            t = "".join(ch.itertext()).strip()
            if n == "link":
                if ch.get("rel", "alternate") != "alternate":
                    continue
                t = t or ch.get("href", "")
            if t:
                v.setdefault(n, t)
        u = urllib.parse.urljoin(base, html.unescape(v.get("link") or v.get("guid") or "").strip())
        if v.get("title") and u.startswith(("http://", "https://")):
            out.append({"h": clean(v["title"]), "u": u,
                        "d": day(v.get("pubdate") or v.get("date") or v.get("published") or v.get("updated"))})
    return out


def news(url):
    """RSS 주소면 그대로 읽고, 홈페이지 주소면 RSS를 찾아 읽는다."""
    err = None
    try:
        b, real = get(url)
        r = parse_feed(b, real)
        if r is not None:
            return r
    except (urllib.error.URLError, PermissionError, TimeoutError, ConnectionError) as e:
        b, real, err = b"", url, e
    tries = []
    for tag in re.findall(r"<link\b[^>]*>", decode(b), re.I):
        h = re.search(r"href\s*=\s*[\"']([^\"']+)", tag, re.I)
        if h and re.search(r"application/(rss|atom)\+xml", tag, re.I):
            tries.append(urllib.parse.urljoin(real, html.unescape(h.group(1))))
    p = urllib.parse.urlsplit(real)
    tries += [f"{p.scheme}://{p.netloc}{x}" for x in ("/rss/allArticle.xml", "/rss", "/feed")]
    for t in list(dict.fromkeys(tries))[:6]:
        try:
            b, r2 = get(t)
            r = parse_feed(b, r2)
        except (urllib.error.URLError, PermissionError, TimeoutError, ConnectionError, ET.ParseError):
            continue
        if r:
            return r
    raise err or LookupError


# ---------- 판례 ----------
def text_of(b):
    s = re.sub(r"(?is)<(script|style|head)\b.*?</\1>", " ", decode(b))
    s = re.sub(r"(?i)<(br|/p|/div|/li|/tr|/td|/th|/h\d|/dd|/dt)\b[^>]*>", "\n", s)
    s = html.unescape(re.sub(r"<[^>]+>", " ", s))
    return "\n".join(x for x in (re.sub(r"\s+", " ", l).strip() for l in s.split("\n")) if x)


def parse_case(t):
    m = re.search(r"([^\n\[\]][^\n]{6,400}?)\s*\[\s*대법원\s*(\d{4})\.\s*(\d{1,2})\.\s*(\d{1,2})\.?\s*(?:선고|자)[^\]]*\]", t)
    if not m:
        return None
    no = CASE_NO.search(t, m.end())
    if not no:
        return None
    title = re.sub(r"^제목\s*:?\s*", "", m.group(1)).strip()
    return {"h": title, "n": no.group(), "d": "%s.%02d.%02d" % (m.group(2), int(m.group(3)), int(m.group(4))),
            "x": t[no.end():no.end() + 60].split("\n")[0]}


def court(url, known, first):
    """법원 누리집 판결 목록에서 개별 판결 글만 읽는다(요지·공보 묶음 제외)."""
    p = urllib.parse.urlsplit(url)
    q = dict(urllib.parse.parse_qsl(p.query)) or {"gubun": "4", "type": "5"}
    out, done, bad = [], set(known), 0
    for page in range(1, (9 if first else 4)):
        b, real = get(urllib.parse.urlunsplit((p.scheme, p.netloc, p.path, urllib.parse.urlencode({**q, "pageIndex": page}), "")))
        links = re.findall(r"(?is)<a\b[^>]*href\s*=\s*[\"']([^\"']*NewsViewAction2?\.work[^\"']*)[\"'][^>]*>(.*?)</a>", decode(b))
        if not links and page == 1:
            raise LookupError
        for h, label in links:
            seq = re.search(r"seqnum=(\d+)", html.unescape(h))
            label = clean(label)
            if not seq or seq.group(1) in done or re.search(r"요지$|요약본|공보", label):
                continue
            done.add(seq.group(1))
            path = urllib.parse.urlsplit(urllib.parse.urljoin(real, html.unescape(h))).path
            u = f"{p.scheme}://{p.netloc}{path}?seqnum={seq.group(1)}&gubun={q.get('gubun', '4')}"
            try:
                r = parse_case(text_of(get(u)[0]))
            except (urllib.error.URLError, TimeoutError, ConnectionError):
                r = None
            if r:
                out.append({**r, "u": u})
            else:
                bad += 1
    if bad and not out:
        raise LookupError
    return out


def law_api(oc, words):
    """법제처 판례 검색(선택). 인증값이 든 주소는 결과에 넣지 않는다."""
    out = {}
    for w in words:
        b, _ = get("https://www.law.go.kr/DRF/lawSearch.do?" + urllib.parse.urlencode(
            {"OC": oc, "target": "prec", "type": "JSON", "query": w, "search": 2, "display": 30, "sort": "ddes"}))
        r = json.loads(decode(b)).get("PrecSearch", {}).get("prec", [])
        for x in [r] if isinstance(r, dict) else r:
            i, name = str(x.get("판례일련번호", "")), clean(x.get("사건명"))
            if i.isdigit() and LABOR.search(name) and "대법원" in (x.get("법원명") or "대법원"):
                e = out.setdefault(i, {"h": name, "n": clean(x.get("사건번호")).split(",")[0], "d": day(x.get("선고일자")), "x": "",
                                       "u": f"https://www.law.go.kr/LSW/precInfoP.do?precSeq={i}"})
                e["x"] += " " + w
    return list(out.values())


# ---------- 전체 흐름 ----------
def run():
    c = load_config(os.environ.get("HR_CONFIG", ""))
    now = datetime.now(KST)
    today = now.strftime("%Y.%m.%d")
    try:
        with open(OUT, encoding="utf-8") as f:
            old = json.load(f).get("items", [])
    except (OSError, ValueError):
        old = []
    items, seen, seen_no = [], set(), set()

    def add(k, r, m, tags=None):
        limit = (now - timedelta(days=KEEP[k])).strftime("%Y.%m.%d")
        c0 = r.get("c") or today
        if (r["d"] or c0) < limit or not r["h"] or r["u"] in seen or not r["u"].startswith(("http://", "https://")):
            return False
        if banned(c, r["h"], m, r.get("x", "")) or banned_url(c, r["u"]) or PII.search(r["h"]):
            return False
        g = classify(c, r["h"] + " " + r.get("x", ""))
        if not g and tags and not any(nz(x) in nz(r["h"]) for x in c["x"]):
            now_a, now_t = {q["a"] for q in c["kw"]}, {q["t"] for q in c["kw"]}
            g = [a for a in tags[0] if a in now_a], [t for t in tags[1] if t in now_t]
            g = g if g[0] and g[1] else None
        if not g:
            return False
        key = r["n"] if k == "case" else nz(m + r["h"])
        if key in seen_no:
            return False
        seen.add(r["u"]); seen_no.add(key)
        e = {"k": k, "d": r["d"], "c": c0, "m": m, "h": r["h"], "u": r["u"], "a": g[0], "t": g[1]}
        if k == "case":
            e["n"] = r["n"]
        items.append(e)
        return True

    # 지난 자료도 지금의 차단·제외·키워드 기준으로 다시 거른다. 판례는 본문 기준 분류를 유지한다.
    for r in old:
        if set(r) <= FIELDS and r.get("k") in KEEP and {"d", "c", "m", "h", "u", "a", "t"} <= set(r):
            add(r["k"], r, r["m"], (r["a"], r["t"]) if r["k"] == "case" else None)
    kept = len(items)
    cases = [r for r in items if r["k"] == "case"]
    known = [s.group(1) for s in (re.search(r"seqnum=(\d+)", r["u"]) for r in cases) if s]

    ok, n = 0, len(c["src"])
    for i, s in enumerate(c["src"], 1):
        if not s["u"]:
            log(f"출처 {i}/{n}: 주소 없음, 건너뜀"); continue
        host = urllib.parse.urlsplit(s["u"]).netloc
        if "law.go.kr" in host:
            log(f"출처 {i}/{n}: 법령정보 API로 처리"); continue
        try:
            is_court = s["type"] == "판례"
            rows = court(s["u"], known, not known) if is_court else news(s["u"])
            hit = sum(add("case" if is_court else "news", r, s["m"]) for r in rows)
            ok += 1
            log(f"출처 {i}/{n}: {len(rows)}건 확인, {hit}건 추가")
        except urllib.error.HTTPError as e:
            log(f"출처 {i}/{n}: 실패 (응답 코드 {e.code})")
        except PermissionError:
            log(f"출처 {i}/{n}: 해당 사이트가 자동 수집을 허용하지 않음")
        except LookupError:
            log(f"출처 {i}/{n}: 실패 (읽을 수 있는 목록을 찾지 못함)")
        except Exception as e:
            log(f"출처 {i}/{n}: 실패 ({type(e).__name__})")
    oc = os.environ.get("LAW_OC", "").strip()
    if oc:
        try:
            words = list(dict.fromkeys(k["w"][0] for k in c["kw"] if k["a"] in ("노무", "보상", "평가", "승진·승급")))[:20]
            rows = law_api(oc, words)
            hit = sum(add("case", r, "국가법령정보센터") for r in rows)
            ok += 1
            log(f"법령정보 API: {len(rows)}건 확인, {hit}건 추가")
        except Exception as e:
            log(f"법령정보 API: 실패 ({type(e).__name__})")
    if not ok:
        raise Stop("모든 출처에서 수집에 실패했습니다. 기존 화면을 그대로 둡니다.")

    items.sort(key=lambda r: (r["d"] or r["c"], r["c"]), reverse=True)
    data = {"updated": now.strftime("%Y.%m.%d %H:%M"), "sources": ok, "items": items}
    final_check(c, data)
    with open(OUT, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=0)
    log(f"완료: 기존 {kept}건 유지, 신규 {len(items) - kept}건, 전체 {len(items)}건")


def final_check(c, data):
    """공개 직전 마지막 점검. 하나라도 걸리면 저장하지 않는다."""
    for r in data["items"]:
        if not set(r) <= FIELDS:
            raise Stop("허용되지 않은 항목이 있어 공개를 멈췄습니다.")
        shown = " ".join([r["h"], r["m"], r.get("n", ""), *r["a"], *r["t"]])
        if banned(c, shown) or banned_url(c, r["u"]):
            raise Stop("차단 단어가 발견되어 공개를 멈췄습니다.")
        if PII.search(shown):
            raise Stop("개인정보 형식이 발견되어 공개를 멈췄습니다.")


if __name__ == "__main__":
    try:
        run()
    except Stop as e:
        log(f"중단: {e}"); sys.exit(1)
    except Exception as e:  # 오류 상세에 설정 내용이 섞일 수 있어 종류만 남긴다
        tb = e.__traceback__
        while tb.tb_next:
            tb = tb.tb_next
        log(f"오류: {type(e).__name__} (위치 {tb.tb_lineno})"); sys.exit(1)
