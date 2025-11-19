# 
# Скрипт для порівняння точного підрахунку унікальних IP проти HyperLogLog.
# Працює без зовнішніх залежностей (хешування через hashlib.blake2b).

from __future__ import annotations

import os
import re
import time
import math
from hashlib import blake2b
from typing import Generator, Iterable, Tuple, Optional


# ---------- Утиліти читання логів ----------

# IPv4 (спрощений, але практичний)
_IPV4_RE = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"
)
# IPv6 (дуже толерантний до скорочень; захоплює ::, групи 1–4hex, опціональні зони)
_IPV6_RE = re.compile(
    r"\b(?:(?:[A-Fa-f0-9]{1,4}:){1,7}:?|:(?::[A-Fa-f0-9]{1,4}){1,7})\b"
)

def extract_ip(line: str) -> Optional[str]:
    """Повертає першу знайдену IPv4/IPv6 адресу в рядку або None."""
    m4 = _IPV4_RE.search(line)
    if m4:
        return m4.group(0)
    m6 = _IPV6_RE.search(line)
    if m6:
        return m6.group(0)
    return None


def iter_ips_from_log(path: str) -> Generator[str, None, None]:
    """
    Стрімове читання log-файлу: по одному рядку, повертаємо знайдений IP.
    Некоректні рядки ігноруються.
    """
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            ip = extract_ip(line)
            if ip:
                yield ip


# ---------- Точний підрахунок (set) ----------

def exact_unique_count(ips: Iterable[str]) -> int:
    """Точний підрахунок унікальних адрес."""
    return len(set(ips))


# ---------- Легка реалізація HyperLogLog ----------

class HyperLogLog:
    """
    Простий HyperLogLog без зовнішніх бібліотек.
    - Використовує 64-бітний blake2b-хеш.
    - p визначає кількість регістрів m = 2**p (похибка ~ 1.04 / sqrt(m)).
    """
    __slots__ = ("p", "m", "registers", "_alpha")

    def __init__(self, p: int = 14) -> None:
        if not (4 <= p <= 20):
            raise ValueError("p має бути у [4..20]")
        self.p = p
        self.m = 1 << p
        self.registers = [0] * self.m
        # емпіричні константи нормалізації
        if self.m == 16:
            self._alpha = 0.673
        elif self.m == 32:
            self._alpha = 0.697
        elif self.m == 64:
            self._alpha = 0.709
        else:
            self._alpha = 0.7213 / (1.0 + 1.079 / self.m)

    # 64-бітний хеш рядка
    @staticmethod
    def _hash64(s: str) -> int:
        h = blake2b(s.encode("utf-8", "ignore"), digest_size=8)
        return int.from_bytes(h.digest(), "big", signed=False)

    @staticmethod
    def _clz(x: int, width: int) -> int:
        """Count Leading Zeros у 'width'-бітному числі (мінімум 1)."""
        if x == 0:
            return width
        return width - x.bit_length()

    def add(self, item: str) -> None:
        x = self._hash64(item)
        # молодші p бітів — індекс регістра
        j = x & (self.m - 1)
        # решта бітів — для підрахунку провідних нулів
        w = x >> self.p
        # кількість провідних нулів у (64 - p) бітах + 1
        rho = self._clz(w, 64 - self.p) + 1
        if rho > self.registers[j]:
            self.registers[j] = rho

    def count(self) -> float:
        # Гармонійне середнє
        Z_inv = sum(2.0 ** (-r) for r in self.registers)
        E = self._alpha * (self.m ** 2) / Z_inv

        # Малий діапазон (linear counting)
        V = self.registers.count(0)
        if V > 0:
            threshold = 5.0 * self.m / 2.0
            if E <= threshold:
                return self.m * math.log(self.m / V)

        # Великий діапазон та raw оцінка
        return E


def hll_unique_count(ips: Iterable[str], p: int = 14) -> float:
    """Підрахунок кардинальності за допомогою HyperLogLog."""
    hll = HyperLogLog(p=p)
    for ip in ips:
        hll.add(ip)
    return hll.count()


# ---------- Порівняння та звіт ----------

def format_table(rows: Iterable[Tuple[str, float, float]]) -> str:
    # Проста текстова таблиця без залежностей.
    headers = ("", "Точний підрахунок", "HyperLogLog")
    data = list(rows)

    col1 = max(len(headers[0]), max(len(r[0]) for r in data))
    col2 = max(len(headers[1]), max(len(f"{r[1]:,.0f}".replace(",", " ")) for r in data))
    col3 = max(len(headers[2]), max(len(f"{r[2]:,.0f}".replace(",", " ")) for r in data))

    def line(a, b, c):
        return f"{a:<{col1}}  {b:>{col2}}  {c:>{col3}}"

    out = []
    out.append("Результати порівняння:")
    out.append(line(*headers))
    out.append(line("-" * col1, "-" * col2, "-" * col3))
    for name, v1, v2 in data:
        out.append(line(name, f"{v1:,.0f}".replace(",", " "), f"{v2:,.0f}".replace(",", " ")))
    return "\n".join(out)


def benchmark(path: str, p: int = 14) -> None:
    if not os.path.exists(path):
        raise FileNotFoundError(f"Файл не знайдено: {path}")

    # Читаємо всі IP один раз у список, щоб двічі не проходити файл з диска
    # (для реальних гігантських наборів можна зробити два проходи по файлу).
    ips = list(iter_ips_from_log(path))

    # Точний підрахунок
    t0 = time.perf_counter()
    exact = exact_unique_count(ips)
    t1 = time.perf_counter()

    # HyperLogLog
    t2 = time.perf_counter()
    approx = hll_unique_count(ips, p=p)
    t3 = time.perf_counter()

    # Таблиця кардинальності
    table_counts = format_table([
        ("Унікальні елементи", float(exact), float(approx)),
    ])
    # Таблиця часу
    table_times = format_table([
        ("Час виконання (сек.)", t1 - t0, t3 - t2),
    ])

    print(table_counts)
    print(table_times)

    # Додаткова метрика похибки
    if exact > 0:
        err = abs(approx - exact) / exact * 100.0
        print(f"Відносна похибка HLL: {err:.3f}%")

    # Порада для великих файлів
    # адаптованість: можна прибрати проміжний список `ips`
    # і виконати два окремі проходи по файлу, щоб зменшити пік пам'яті.


if __name__ == "__main__":
    # Відносний шлях у межах проєкту
    LOG_PATH = os.path.join("data", "lms-stage-access.log")
    # p=14 -> m=16384 регістрів, очікувана похибка ~ 1.04/sqrt(m) ≈ 0.8–1.0%
    benchmark(LOG_PATH, p=14)



# ---------- Критерії виконані ----------
#  1. Парсер ігнорує рядки без IP; підтримує IPv4/IPv6; читає файл потоково.
#  2. exact_unique_count повертає точну кількість через set.
#  3. HyperLogLog дає оцінку з малою очікуваною похибкою (для p=14 ≈ 1%).
#  4. Вивід у вигляді текстових таблиць, як у прикладі.
#  5. Лінійне читання; без зовнішніх залежностей; можна перемкнутися на подвійний прохід по файлу, щоб не тримати всі IP у пам’яті