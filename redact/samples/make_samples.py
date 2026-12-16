"""Deterministic synthetic sample generator (220 rows).

Every row is {id, category, text, expect:[{type, value}]}.  All numbers come
from reserved 138/139/150 ranges; names and addresses are invented.
"""
from __future__ import annotations

import json
import random
from pathlib import Path

rng = random.Random(20261214)

SURNAMES = list("王李张刘陈杨黄赵吴周徐孙马朱胡郭何高林罗郑梁谢宋唐许韩冯邓曹彭曾肖田董袁潘于蒋蔡余杜叶程苏魏吕丁任沈姚卢姜崔钟谭陆汪范金石廖贾夏韦付方白邹孟熊秦邱江尹薛闫段雷侯龙史陶黎贺顾毛郝龚邵万钱严覃武戴莫孔向汤")
GIVEN = list("伟芳娜秀英敏静丽强磊军洋勇艳杰娟涛明超秀霞平刚桂英华建国建平志强文轩子涵雨欣梓涵一诺思远")

CITIES = [
    ("浙江省", "杭州市", "西湖区", "文三路"),
    ("浙江省", "杭州市", "拱墅区", "莫干山路"),
    ("浙江省", "宁波市", "鄞州区", "天童北路"),
    ("江苏省", "南京市", "鼓楼区", "中山北路"),
    ("江苏省", "苏州市", "姑苏区", "人民路"),
    ("广东省", "深圳市", "南山区", "科苑南路"),
    ("四川省", "成都市", "武侯区", "人民南路"),
    ("湖北省", "武汉市", "江汉区", "解放大道"),
    ("山东省", "青岛市", "市南区", "香港中路"),
    ("河南省", "郑州市", "金水区", "花园路"),
]

FOREIGN = [
    "Tony Stark", "Emily Clark", "Michael Brown", "Sarah Wilson", "David Miller",
    "Anna Petrova", "John Smith", "Maria Garcia", "Peter Novak", "Linda Evans",
    "Kevin Liu", "Sophie Martin", "Daniel Kim", "Grace Chen", "Robert Hall",
    "Nina Patel", "Tom Baker", "Lucy Adams", "Mark Evans", "Amy Turner",
]

_ID_W = [7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2]
_ID_C = "10X98765432"


def make_phone() -> str:
    return rng.choice(["138", "139", "150", "151", "158", "186", "188"]) + "".join(
        rng.choice("0123456789") for _ in range(8)
    )


def make_id18() -> str:
    area = rng.choice(["330106", "330105", "330203", "320106", "320508", "440305", "510107", "420103", "370202", "410105"])
    birth = f"{rng.randint(1985, 2004)}{rng.randint(1, 12):02d}{rng.randint(1, 28):02d}"
    seq = f"{rng.randint(1, 999):03d}"
    body = area + birth + seq
    total = sum(int(c) * w for c, w in zip(body, _ID_W))
    return body + _ID_C[total % 11]


def make_bad_id() -> str:
    good = make_id18()
    return good[:-1] + ("0" if good[-1] != "0" else "1")


def make_card() -> str:
    n = rng.choice([16, 17, 18, 19])
    body = "622202" + "".join(rng.choice("0123456789") for _ in range(n - 7))
    digits = [int(c) for c in body]
    total, alt = 0, True
    for d in reversed(digits):
        if alt:
            d *= 2
            if d > 9:
                d -= 9
        total += d
        alt = not alt
    check = (10 - total % 10) % 10
    return body + str(check)


def cn_name() -> str:
    return rng.choice(SURNAMES) + "".join(rng.choice(GIVEN) for _ in range(rng.choice([1, 2])))


def address() -> str:
    prov, city, dist, road = rng.choice(CITIES)
    return f"{prov}{city}{dist}{road}{rng.randint(1, 299)}号{rng.randint(1, 6)}单元{rng.randint(101, 2504)}室"


rows = []


def add(category: str, text: str, expect: list) -> None:
    rows.append({"id": f"s{len(rows) + 1:03d}", "category": category, "text": text, "expect": expect})


# 1) phones with spaces (20)
for _ in range(20):
    p = make_phone()
    add("space_phone", f"你好，我的手机号是 {p[:3]} {p[3:7]} {p[7:]}，晚上七点后方便接电话", [{"type": "phone", "value": p}])

# 2) phones with hyphens (20)
for _ in range(20):
    p = make_phone()
    add("hyphen_phone", f"联系方式 {p[:3]}-{p[3:7]}-{p[7:]}，白天都可以打", [{"type": "phone", "value": p}])

# 3) +86 phones (10)
for _ in range(10):
    p = make_phone()
    add("plus86_phone", f"+86 {p[:3]} {p[3:7]} {p[7:]} 是我常用号，可以加微信", [{"type": "phone", "value": p}])

# 4) address mixed with other text (20)
for _ in range(20):
    a = address()
    add("address_mixed", f"我现在住{a}，骑车到站点大概十五分钟", [{"type": "address", "value": a}])

# 5) foreign names (20)
for _ in range(20):
    n = FOREIGN[len(rows) % len(FOREIGN)]
    add("foreign_name", f"I am {n}, I want to apply for the rider position", [{"type": "name", "value": n}])

# 6) Chinese-English mixed (20)
for _ in range(20):
    name = cn_name()
    p = make_phone()
    add(
        "cn_en_mixed",
        f"我叫{name}，送过 meituan 两年，电话 {p[:3]}-{p[3:7]}-{p[7:]}",
        [{"type": "name", "value": name}, {"type": "phone", "value": p}],
    )

# 7) normal text (40) - must produce zero detections
normal_templates = [
    "我在余杭区跑过半年的众包，想转全职看看",
    "电动车是自己买的，电池能跑八十公里，够一天用",
    "上个月刚从老家来杭州，想找个稳定的活干",
    "站点离我住的地方不远，骑车十分钟能到",
    "之前开过小货车，有 C1 驾照，配送也做过",
    "我每周能上六天班，早上八点到晚上八点都可以",
    "想问一下入职需要准备什么材料，健康证还在办",
    "听说这边是按单结算，想了解一下大概什么时候能上岗",
    "我朋友也在你们站点跑单，他介绍我来的",
    "想问一下跑单的车是公司配还是自己买，充电方便吗",
]
for i in range(40):
    add("normal_text", normal_templates[i % len(normal_templates)] + "，" + f"这是第{i + 1}次咨询。", [])

# 8) non-phone numbers (20)
non_phone = [
    "我的订单号是 20251214000123，麻烦帮我查一下",
    "客服热线 400-123-4567 打不通，人工一直排队",
    "快递单号 SF1234567890123 已经显示签收了",
    "我的工号 E10086，之前是在宁波站点跑的",
    "预约时间是 12 月 20 日上午 10:30，站点在人民路",
    "银行卡后四位 4321，不用发给我",
    "身份证号我记不清，就记得是 3301 开头",
    "我 1991 年 5 月出生，今年 34 岁，能跑全职",
    "下周一到周五都可以面试，下午两点后人少",
    "我住在滨江区，距离站点大概 3.5 公里，骑车 12 分钟",
]
for i in range(20):
    add("non_phone_number", non_phone[i % len(non_phone)] + f"（补充 {i + 1}）", [])

# 9) bad checksum ids (10) - must not be flagged
for _ in range(10):
    bad = make_bad_id()
    add("bad_checksum_id", f"我身份证号是 {bad}，上次填错了不知道还能不能改", [])

# 10) other valid PII (40): 12 ids, 12 cards, 10 cn names in context, 6 combined
for _ in range(12):
    iid = make_id18()
    add("valid_id", f"身份证号码 {iid}，已年满 18 周岁", [{"type": "id_card", "value": iid}])
for _ in range(12):
    c = make_card()
    add("valid_card", f"工资银行卡号 {c}，开户行是工商银行", [{"type": "bank_card", "value": c}])
for _ in range(10):
    n = cn_name()
    add("cn_name_ctx", f"您好，我姓{n[0]}，我叫{n}，想咨询报名", [{"type": "name", "value": n}])
for _ in range(6):
    n = cn_name()
    p = make_phone()
    a = address()
    iid = make_id18()
    add(
        "combined",
        f"我叫{n}，手机 {p[:3]} {p[3:7]} {p[7:]}，身份证 {iid}，住{a}",
        [
            {"type": "name", "value": n},
            {"type": "phone", "value": p},
            {"type": "id_card", "value": iid},
            {"type": "address", "value": a},
        ],
    )

if __name__ == "__main__":
    out = Path(__file__).with_name("samples.jsonl")
    with out.open("w", encoding="utf-8") as fh:
        for r in rows:
            fh.write(json.dumps(r, ensure_ascii=False) + "\n")
    print(f"wrote {len(rows)} samples to {out}")
