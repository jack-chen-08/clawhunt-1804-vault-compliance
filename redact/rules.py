"""Redaction library: find PII in free text and replace it with tokens.

Usage:
    from redact import redact
    masked, mapping = redact("我叫张伟，手机 138 0013 8000")
    # masked  = '我叫〔姓名_1〕，手机 〔手机号_1〕'
    # mapping = {'〔姓名_1〕': '张伟', '〔手机号_1〕': '13800138000'}

Detection rules combine regex with a validation step (checksum / Luhn /
surname list / context words) so plain digit runs are not blindly flagged.
"""
from __future__ import annotations

import re
from typing import Dict, List, NamedTuple, Tuple

TYPE_NAMES = {
    "phone": "手机号",
    "id_card": "身份证",
    "name": "姓名",
    "bank_card": "银行卡",
    "address": "地址",
}

SURNAMES = set(
    "王李张刘陈杨黄赵吴周徐孙马朱胡郭何高林罗郑梁谢宋唐许韩冯邓曹彭曾肖田董袁潘于蒋蔡余杜叶程苏魏吕丁任沈姚卢姜崔钟谭陆汪范金石廖贾夏韦付方白邹孟熊秦邱江尹薛闫段雷侯龙史陶黎贺顾毛郝龚邵万钱严覃武戴莫孔向汤"
    "安鲍毕卞薄岑常车成池褚崔党狄翟刁丁董都樊范房费傅甘高葛耿龚宫苟辜古谷顾管郭桂国过杭郝何贺赫衡洪胡花华桓黄惠霍姬吉纪季贾简江姜蒋焦金靳景敬居鞠孔寇匡况赖兰蓝老雷冷黎李厉利连廉梁林蔺凌刘柳龙娄楼卢芦鲁陆路吕律栾罗兰"
)

_FOREIGN_STOPWORDS = {"The", "This", "That", "Please", "Hello", "Thanks", "Thank", "Order", "Station"}

PHONE_RE = re.compile(r"(?<![\d])(?:\+?86[\s\-]?)?1[3-9]\d(?:[\s\-]?\d){8}(?![\d])")
ID18_RE = re.compile(r"(?<![\dA-Za-z])\d{17}[\dXx](?![\dA-Za-z])")
ID15_RE = re.compile(r"(?<!\d)\d{15}(?!\d)")
CARD_RE = re.compile(r"(?<![\d])(?:\d[ \-]?){15,18}\d(?![\d])")
ADDR_RE = re.compile(
    r"[\u4e00-\u9fa5]{2,4}(?:省|自治区|市)[\u4e00-\u9fa5]{0,6}(?:市|区|县|旗)?"
    r"[\u4e00-\u9fa5A-Za-z0-9]{0,10}(?:路|街|大道|巷|弄|村|镇)[\u4e00-\u9fa5A-Za-z0-9\- ]{0,12}"
    r"\d{1,5}(?:\s?(?:号|栋|幢))?(?:\s?[\u4e00-\u9fa5\d\-]{0,8}(?:单元|室|号|层|楼))?"
)
NAME_CTX_BEFORE = re.compile(r"(?:我叫|名字叫|名字是|姓名[:：]?\s*|联系人[:：]?\s*|叫我|我是)\s*([\u4e00-\u9fa5]{2,4})")
NAME_CTX_AFTER = re.compile(r"([\u4e00-\u9fa5]{2,3})(?:先生|女士|师傅|小姐)")
NAME_FOREIGN = re.compile(r"\b([A-Z][a-z]{1,15}(?:\s+[A-Z][a-z]{1,15}){1,2})\b")

_ID_WEIGHTS = [7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2]
_ID_CHECK = "10X98765432"
_PROVINCES = {
    "11", "12", "13", "14", "15", "21", "22", "23", "31", "32", "33", "34", "35", "36", "37",
    "41", "42", "43", "44", "45", "46", "50", "51", "52", "53", "54", "61", "62", "63", "64",
    "65", "71", "81", "82", "91",
}


class Finding(NamedTuple):
    start: int
    end: int
    kind: str
    value: str


def digits(text: str) -> str:
    return re.sub(r"\D", "", text)


def valid_phone(raw: str) -> bool:
    d = digits(raw)
    if d.startswith("86") and len(d) == 13:
        d = d[2:]
    return len(d) == 11 and d[0] == "1" and d[1] in "3456789"


def valid_id18(raw: str) -> bool:
    if len(raw) != 18:
        return False
    if raw[:2] not in _PROVINCES:
        return False
    birth = raw[6:14]
    if not ("1900" <= birth[:4] <= "2025" and "01" <= birth[4:6] <= "12" and "01" <= birth[6:8] <= "31"):
        return False
    total = sum(int(c) * w for c, w in zip(raw[:17], _ID_WEIGHTS))
    return _ID_CHECK[total % 11] == raw[-1].upper()


def valid_id15(raw: str) -> bool:
    if len(raw) != 15 or raw[:2] not in _PROVINCES:
        return False
    if "1900" <= "19" + raw[6:8] <= "2025" and "01" <= raw[8:10] <= "12" and "01" <= raw[10:12] <= "31":
        return True
    return False


def luhn(d: str) -> bool:
    total, alt = 0, False
    for ch in reversed(d):
        n = int(ch)
        if alt:
            n *= 2
            if n > 9:
                n -= 9
        total += n
        alt = not alt
    return total % 10 == 0


def valid_card(raw: str) -> bool:
    d = digits(raw)
    if not (16 <= len(d) <= 19 and luhn(d)):
        return False
    # A malformed 18-digit ID (bad check digit) can still pass Luhn and start
    # with 4/62/5; its leading 6 digits are a province code and chars 7-14 are
    # a plausible birth date, which no bank card has.
    if len(d) == 18 and d[:2] in _PROVINCES:
        birth = d[6:14]
        if "1900" <= birth[:4] <= "2025" and "01" <= birth[4:6] <= "12" and "01" <= birth[6:8] <= "31":
            return False
    # UnionPay 62 / Visa 4 / MasterCard 5 / JCB 3 / Amex 37 -- keeps malformed
    # 18-digit ID numbers (which also pass Luhn 10% of the time) out of this bucket.
    return d[:2] in ("62", "34", "37", "35", "36") or d[0] in ("4", "5")


def find_phones(text: str) -> List[Finding]:
    out = []
    for m in PHONE_RE.finditer(text):
        if valid_phone(m.group()):
            out.append(Finding(m.start(), m.end(), "phone", digits(m.group())[-11:]))
    return out


def find_ids(text: str) -> List[Finding]:
    out = []
    for m in ID18_RE.finditer(text):
        if valid_id18(m.group()):
            out.append(Finding(m.start(), m.end(), "id_card", m.group().upper()))
    for m in ID15_RE.finditer(text):
        if valid_id15(m.group()):
            out.append(Finding(m.start(), m.end(), "id_card", m.group()))
    return out


def find_cards(text: str, taken: List[Finding]) -> List[Finding]:
    out = []
    for m in CARD_RE.finditer(text):
        if any(t.start <= m.start() < t.end for t in taken):
            continue
        if valid_card(m.group()):
            out.append(Finding(m.start(), m.end(), "bank_card", digits(m.group())))
    return out


def find_addresses(text: str) -> List[Finding]:
    out = []
    for m in ADDR_RE.finditer(text):
        seg = m.group()
        if not re.search(r"(区|县|市|旗)", seg):
            continue
        out.append(Finding(m.start(), m.end(), "address", seg))
    return out


_NAME_REJECT = set("省市区县镇村路街号人先生女士师傅的了在有是不")


def _plausible_cn_name(cand: str) -> bool:
    return (
        len(cand) >= 2
        and cand[0] in SURNAMES
        and not any(ch in _NAME_REJECT for ch in cand[1:])
    )


def find_names(text: str, taken: List[Finding]) -> List[Finding]:
    out = []
    for m in NAME_CTX_BEFORE.finditer(text):
        cand = m.group(1)
        if _plausible_cn_name(cand) and 2 <= len(cand) <= 4:
            start = m.start(1)
            if not any(t.start < start + len(cand) and start < t.end for t in taken):
                out.append(Finding(start, start + len(cand), "name", cand))
    for m in NAME_CTX_AFTER.finditer(text):
        cand = m.group(1)
        if _plausible_cn_name(cand) and 2 <= len(cand) <= 3:
            start = m.start(1)
            if not any(t.start < start + len(cand) and start < t.end for t in taken):
                out.append(Finding(start, start + len(cand), "name", cand))
    for m in NAME_FOREIGN.finditer(text):
        cand = m.group(1)
        words = cand.split()
        if any(w in _FOREIGN_STOPWORDS for w in words):
            continue
        out.append(Finding(m.start(1), m.end(1), "name", cand))
    return out


def _dedupe(findings: List[Finding]) -> List[Finding]:
    findings = sorted(findings, key=lambda f: (f.start, -(f.end - f.start)))
    kept: List[Finding] = []
    for f in findings:
        if kept and f.start < kept[-1].end:
            continue
        kept.append(f)
    return kept


def detect(text: str) -> List[Finding]:
    taken: List[Finding] = []
    taken += find_ids(text)
    taken += find_phones(text)
    taken += find_addresses(text)
    taken = _dedupe(taken)
    taken += find_cards(text, taken)
    taken = _dedupe(taken)
    taken += find_names(text, taken)
    return _dedupe(taken)


def redact(text: str) -> Tuple[str, Dict[str, str]]:
    """Return (masked_text, mapping placeholder -> original value)."""
    findings = detect(text)
    counters: Dict[str, int] = {}
    mapping: Dict[str, str] = {}
    out: List[str] = []
    cursor = 0
    for f in findings:
        label = TYPE_NAMES[f.kind]
        counters[label] = counters.get(label, 0) + 1
        placeholder = f"〔{label}_{counters[label]}〕"
        out.append(text[cursor : f.start])
        out.append(placeholder)
        mapping[placeholder] = f.value
        cursor = f.end
    out.append(text[cursor:])
    return "".join(out), mapping


def restore(masked: str, mapping: Dict[str, str]) -> str:
    """Controlled-environment backfill (server side only)."""
    for placeholder, value in mapping.items():
        masked = masked.replace(placeholder, value)
    return masked
