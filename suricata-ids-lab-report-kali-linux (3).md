# Практична робота: Розгортання та налаштування Suricata IDS на Kali Linux

## 1. Мета роботи

Ознайомитися з принципами роботи систем виявлення та запобігання вторгненням (IDS/IPS), розгорнути та налаштувати **Suricata IDS** у віртуальному середовищі, перевірити оновлення сигнатур, аналіз логів у форматі **EVE JSON** (за допомогою `jq`), реалізувати локальні правила з презентації та два додаткові власні правила, а також задокументувати результати у публічному GitHub-репозиторії.

---

## 2. Середовище та відмінності від презентації

У презентації базовим середовищем вказано Ubuntu 22 з інтерфейсом `enp0s3` та підключенням PPA-репозиторію `ppa:oisf/suricata-stable`. У цій роботі стенд повністю розгорнуто на **Kali Linux** у віртуальній машині:

* **ОС:** Kali Linux (4 ядра CPU)
* **Мережевий інтерфейс:** `eth0` (`192.168.66.142/24`, додатково присутній `docker0` з адресою `172.17.0.1/16`)
* **Інструмент IDS:** Suricata `8.0.8 RELEASE` (підтримка `AF_PACKET`, `NFQueue`, `eBPF`, `XDP`, `Detection enabled: yes`)
* **Допоміжні утиліти:** `suricata-update`, `jq`, `curl`, `nano`
* **Особливість встановлення на Kali:** Ubuntu PPA не використовувався; пакети встановлено зі стандартних репозиторіїв через `apt`.

---

## 3. Покрокове виконання

### Крок 1. Перевірка мережі та збірки Suricata

Перевірено стан мережевих інтерфейсів (`ip a`) та інформацію про збірку Suricata (`sudo suricata --build-info | head -n 30`). Підтверджено активний інтерфейс `eth0` та IP-адресу `192.168.66.142/24`.

```bash
ip a
sudo suricata --build-info | head -n 30
```

![Мережа та збірка Suricata](screenshots/img1.jpg)

### Крок 2. Налаштування `HOME_NET` у `/etc/suricata/suricata.yaml`

Після створення резервної копії конфігураційного файлу в секції `vars.address-groups` задано локальну підмережу `HOME_NET` відповідно до адреси інтерфейсу `eth0` (а за потреби — з урахуванням `docker0`):

```yaml
vars:
  address-groups:
    HOME_NET: "[192.168.66.0/24]"
    EXTERNAL_NET: "!$HOME_NET"
```

Перевірку збереження та синтаксису виконано командою:

```bash
grep -n "HOME_NET:" /etc/suricata/suricata.yaml
sudo suricata -T -c /etc/suricata/suricata.yaml -i eth0
```

### Крок 3. Оновлення правил та запуск Suricata

Завантажено актуальний набір сигнатур Emerging Threats Open за допомогою `sudo suricata-update` (завантажено 69 794 правила, активовано 53 807), виконано перевірку конфігурації (`-T`) та запущено двигун у живому режимі (`-v`) з ініціалізацією вихідних файлів `fast.log`, `eve.json` та `stats.log`.

```bash
sudo suricata-update
sudo suricata -T -c /etc/suricata/suricata.yaml -i eth0
sudo suricata -c /etc/suricata/suricata.yaml -i eth0 -v
```

![Оновлення правил та перевірка конфігурації](screenshots/img2.jpg)

### Крок 4. Тестування базової активності та моніторинг `fast.log`

Для перевірки роботи сенсора запущено моніторинг `/var/log/suricata/fast.log` та виконано тестовий запит `curl`:

```bash
sudo tail -f /var/log/suricata/fast.log
curl -A "curl/7.88.1" http://testmynids.org/uid/index.html
```

У логах зафіксовано мережеву активність на `eth0` (зокрема алерт `ET INFO Possible Kali Linux hostname in DHCP Request Packet` на `192.168.66.254:67`).

![Тестовий запит curl](screenshots/img3.png) ![Моніторинг fast.log](screenshots/img4.png)

### Крок 5. Аналіз структурованих логів EVE JSON через `jq`

Перевірено формат журналювання **EVE JSON** (`/var/log/suricata/eve.json`) з фільтрацією та форматуванням через `jq`:

```bash
sudo tail -n 50 /var/log/suricata/eve.json | jq 'select(.event_type=="stats")'
```

У виводі підтверджено лічильники транзакцій протоколів (`http`, `dns_udp`, `ntp`, `dhcp`), стан `memcap` та `file_store`.

![Логи EVE JSON через jq](screenshots/img5.png)

### Крок 6. Створення локальних правил та 2 додаткових правил

У файлі `/var/lib/suricata/rules/local.rules` розміщено два правила з презентації (`sid:10001`, `sid:10002`) та два додаткові власні правила (`sid:10003`, `sid:10004`):

```suricata
# Правила з презентації
alert http any any -> any any (msg:"do not read gossip during work"; flow:to_client,established; classtype:policy-violation; sid:10001; rev:1;)
alert icmp any any -> any any (msg:"finally pinged"; sid:10002; rev:1;)

# Додаткові власні правила
alert tcp any any -> $HOME_NET 22 (msg:"Custom: SSH SYN connection attempt"; flow:to_server; flags:S; classtype:attempted-recon; sid:10003; rev:1;)
alert http any any -> any any (msg:"Custom: Possible SQLi UNION SELECT in URI"; flow:to_server,established; http.uri; content:"UNION"; nocase; content:"SELECT"; nocase; classtype:web-application-attack; sid:10004; rev:1;)
```

#### Пояснення правил

* **`sid:10001`** — виявляє HTTP-відповіді від сервера до клієнта (`flow:to_client,established`) як потенційне порушення корпоративної політики.
* **`sid:10002`** — реагує на ICMP-трафік (`icmp any any -> any any`).
* **`sid:10003`** — фіксує спроби встановлення SSH-з'єднання на порт `22` у межах `HOME_NET` за наявністю TCP-прапора `SYN` (`flags:S`).
* **`sid:10004`** — аналізує HTTP-запити до сервера (`http.uri`) на наявність ключових слів `UNION` та `SELECT` без урахування регістру (`nocase`), що є типовою ознакою SQL-ін'єкції.

![Вміст local.rules](screenshots/img6.png) ![Перелік файлів у /var/lib/suricata/rules](screenshots/img7.png)

### Крок 7. Підключення `local.rules` у `suricata.yaml` та перезапуск

Оскільки за замовчуванням у секції `rule-files:` було вказано лише `suricata.rules`, додано рядок `- local.rules`, після чого виконано перевірку конфігурації та перезапуск Suricata:

```bash
sudo grep -n -A 8 "rule-files:" /etc/suricata/suricata.yaml
sudo suricata -T -c /etc/suricata/suricata.yaml -i eth0
sudo systemctl restart suricata 2>/dev/null || (sudo pkill -x suricata; sudo suricata -c /etc/suricata/suricata.yaml -i eth0 -D)
```

![Підключення local.rules у suricata.yaml](screenshots/img9.png)

### Крок 8. Перевірка спрацювання правил у `/var/log/suricata/fast.log`

Під час моніторингу `fast.log` зафіксовано спрацювання локальних і базових правил:

* **`[1:10002:1]` (`finally pinged`)** — IPv6-ICMP пакети;
* **`[1:10001:1]` (`do not read gossip during work`)** — HTTP-трафік з `103.224.182.211:80`;
* **`[1:10004:1]` (`Custom: Possible SQLi UNION SELECT in URI`)** — HTTP-запити з ознаками `UNION SELECT` у URI;
* **`[1:2022973:1]`** — базова сигнатура Emerging Threats.

![Спрацювання правил у fast.log](screenshots/img8.png)

---

## 4. Структура репозиторію для завантаження на GitHub

```text
suricata-idps-lab/
├── suricata_ids_report.md   # (або README.md)
└── screenshots/
    ├── img1.jpg
    ├── img2.jpg
    ├── img3.png
    ├── img4.png
    ├── img5.png
    ├── img6.png
    ├── img7.png
    ├── img8.png
    └── img9.png
```

---

## 5. Висновки

1. Suricata `8.0.8` коректно працює на Kali Linux (`eth0`) та фіксує як базові сигнатури, так і статистику в форматі EVE JSON.
2. Без явного підключення `local.rules` у `rule-files:` та перезапуску процесу нові сигнатури не активуються.
3. Правила з презентації (`10001`, `10002`) і додаткове правило `10004` успішно спрацювали в `fast.log`; для повної картини в майбутньому доцільно додати ще один скріншот із тестом `sid:10003` (SSH SYN).