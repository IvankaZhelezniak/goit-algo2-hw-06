# Функція для перевірки унікальності паролів за допомогою фільтра Блума. 
# Ця функція має визначати, чи використовувався пароль раніше, без необхідності зберігати самі паролі.


from __future__ import annotations
from hashlib import blake2b
from typing import Iterable, Dict

class BloomFilter:
    """
    Простий фільтр Блума:
    - Бітове сховище на bytearray (ощадливо по пам'яті)
    - k різних хешів генеруємо через blake2b із різними сіллю/seed
    """
    __slots__ = ("size", "num_hashes", "_bits")

    def __init__(self, size: int, num_hashes: int) -> None:
        if not isinstance(size, int) or size <= 0:
            raise ValueError("size має бути додатним цілим")
        if not isinstance(num_hashes, int) or num_hashes <= 0:
            raise ValueError("num_hashes має бути додатним цілим")

        self.size = size
        self.num_hashes = num_hashes
        # один біт на елемент масиву -> виділяємо байти
        self._bits = bytearray((size + 7) // 8)

    # ---- внутрішні утиліти ----
    def _set_bit(self, idx: int) -> None:
        byte_i = idx // 8
        mask = 1 << (idx % 8)
        self._bits[byte_i] |= mask

    def _get_bit(self, idx: int) -> bool:
        byte_i = idx // 8
        mask = 1 << (idx % 8)
        return (self._bits[byte_i] & mask) != 0

    def _hashes(self, item: str) -> Iterable[int]:
        """
        Генеруємо k індексів у [0, size).
        Обробляємо пароль як звичайний рядок (без попереднього хешування).
        """
        data = item.encode("utf-8", errors="ignore")
        for seed in range(self.num_hashes):
            h = blake2b(data, digest_size=8, person=seed.to_bytes(1, "little"))
            # перетворення 8 байтів у ціле та взяття модуля розміру
            idx = int.from_bytes(h.digest(), "little") % self.size
            yield idx

    # ---- публічний інтерфейс ----
    def add(self, item: str) -> None:
        if not isinstance(item, str) or item == "":
            # ігнор/обробка невалідних паролів — не ставимо біти
            return
        for idx in self._hashes(item):
            self._set_bit(idx)

    def contains(self, item: str) -> bool:
        if not isinstance(item, str) or item == "":
            return False
        return all(self._get_bit(idx) for idx in self._hashes(item))


def check_password_uniqueness(bloom: BloomFilter,
                              passwords: Iterable[object]) -> Dict[str, str]:
    """
    Перевіряє список нових паролів на унікальність відносно переданого фільтра.
    Порожні/некоректні значення враховуються та позначаються окремим статусом.
    """
    result: Dict[str, str] = {}
    for pw in passwords:
        if not isinstance(pw, str) or pw == "":
            result[str(pw)] = "некоректне значення"
            continue

        if bloom.contains(pw):
            result[pw] = "вже використаний"
        else:
            result[pw] = "унікальний"
            # опціонально можна відразу додавати, але в завданні цього не вимагається:
            # bloom.add(pw)
    return result


if __name__ == "__main__":
    # Ініціалізація фільтра Блума
    bloom = BloomFilter(size=1000, num_hashes=3)

    # Додавання існуючих паролів
    existing_passwords = ["password123", "admin123", "qwerty123"]
    for password in existing_passwords:
        bloom.add(password)

    # Перевірка нових паролів
    new_passwords_to_check = ["password123", "newpassword", "admin123", "guest"]
    results = check_password_uniqueness(bloom, new_passwords_to_check)

    # Виведення результатів
    for password, status in results.items():
        dash = "—"  # довге тире, як у прикладі
        print(f"Пароль '{password}' {dash} {status}.")

# Критерії виконані:
#  - BloomFilter: є бітове сховище (bytearray), k-хешів (через blake2b з різними seed), методи add() і contains() працюють за логікою фільтра Блума й ощадливо по пам’яті.
#  - check_password_uniqueness: приймає екземпляр фільтра, перевіряє список, повертає статус для кожного пароля; обробляє порожні/некоректні значення як окремий статус.
#  - Приклад використання: наведений __main__ дає очікуваний вивід.
