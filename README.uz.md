<!--
  ServerQalqon: https://github.com/Yescrypt/ServerQalqon
  Copyright (c) 2026/2027 Omadbek Xusanboyev (oultris). MIT License.
-->
<img src="assets/uz/banner.png" alt="ServerQalqon: Linux serveringiz qalqoni, Telegram'da" width="100%">

<h1 align="center">ServerQalqon: serveringiz eskirmasin, begona bexabar kirmasin</h1>

<p align="center"><a href="README.md">English</a> · <b>O&#39;zbekcha</b></p>

<p align="center">
  <b>Eski versiya, ochiq port, begona odam: hammasini birinchi siz bilasiz.</b><br>
  ServerQalqon Linux serveringizni kuzatadi va har muammoni Telegram'da<br>oddiy tilda, tayyor buyrug'i bilan tushuntiradi.
</p>

<p align="center">
  <a href="https://github.com/Yescrypt/ServerQalqon/actions/workflows/ci.yml"><img alt="CI" src="https://img.shields.io/github/actions/workflow/status/Yescrypt/ServerQalqon/ci.yml?branch=main&style=for-the-badge&label=CI&labelColor=0B1220"></a>
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-38BDF8?style=for-the-badge&labelColor=0B1220"></a>
  <img alt="Ubuntu 22.04+, Debian 12+" src="https://img.shields.io/badge/Ubuntu%2022.04%2B%20·%20Debian%2012%2B-supported-22C55E?style=for-the-badge&labelColor=0B1220">
  <a href="https://github.com/Yescrypt/ServerQalqon/stargazers"><img alt="Stars" src="https://img.shields.io/github/stars/Yescrypt/ServerQalqon?style=for-the-badge&color=10B981&labelColor=0B1220"></a>
</p>

<p align="center">
  <img alt="Go" src="https://img.shields.io/badge/Go-00ADD8?style=flat-square&logo=go&logoColor=white">
  <img alt="SQLite" src="https://img.shields.io/badge/SQLite-003B57?style=flat-square&logo=sqlite&logoColor=white">
  <img alt="Telegram" src="https://img.shields.io/badge/Telegram%20bot-26A5E4?style=flat-square&logo=telegram&logoColor=white">
  <img alt="systemd" src="https://img.shields.io/badge/systemd-30D475?style=flat-square&logo=systemd&logoColor=white">
</p>

<p align="center">
  <a href="#installation">O'rnatish</a> ·
  <a href="#features">Imkoniyatlar</a> ·
  <a href="#commands">Buyruqlar</a> ·
  <a href="#blocking">Bloklash</a> ·
  <a href="#security">Xavfsizlik</a> ·
  <a href="#faq">FAQ</a>
</p>

---

**ServerQalqon (SQ)** Linux serveringizni kuzatadi. Nimadir eskirsa, ochiq qolsa yoki kimdir buzib kirsa, o'zingizning Telegram botingizga yozadi. Har xabarda muammo nima ekani, nega muhimligi va uni tuzatadigan buyruq bor. Siz tuzatasiz, **Qildim** tugmasini bosasiz, u qayta tekshiradi.

<a id="installation"></a>

## O'rnatish

Ubuntu 22.04+ yoki Debian 12+ (systemd bilan), amd64 yoki arm64 kerak. Besh daqiqacha vaqt ketadi.

**1-qadam. Bot oching.** Telegram'da [@BotFather](https://t.me/BotFather) ga `/newbot` yozing va bergan tokenini nusxalab oling.

**2-qadam. Dasturni o'rnating.** Serverda shuni bajaring:

```sh
curl -fsSL https://raw.githubusercontent.com/Yescrypt/ServerQalqon/main/install.sh | sh
```

> [!IMPORTANT]
> Bu qator birinchi relizdan boshlab ishlaydi, **reliz esa hali chiqmagan**. Hozircha manba koddan o'rnating. git, jq va Go (versiyasi `go.mod` da) kerak:
>
> ```sh
> git clone https://github.com/Yescrypt/ServerQalqon.git
> cd ServerQalqon
> packaging/build-deb.sh 0.0.0 amd64 dist     # yoki arm64
> sudo apt install ./dist/serverqalqon_0.0.0_amd64.deb
> sudo serverqalqon setup
> ```

**3-qadam. Tokenni qo'ying.** Ekranda faqat yulduzchalar ko'rinadi, keyin serverga qisqa nom so'raladi:

```text
Token kiritish
SQ> **********************************************
```

**4-qadam. Telegram'ingizni ulang.** Botingizda `/start` bosing va ekrandagi kodni yuboring. Shundan keyin bot faqat sizga javob beradi.

**Tayyor.** Birinchi hisobot bir necha daqiqada keladi, server qayta yuklansa, hammasi o'zi ishga tushadi. Ishlayotganini ko'rish:

```sh
systemctl status serverqalqon-bot
```

<p align="center">
  <img src="assets/uz/demo.gif" alt="ServerQalqon o'rnatilishi va Telegram'dagi birinchi xabarlar" width="100%">
</p>
<p align="center"><sub>Rasmlar dasturning o'z matnlaridan, namuna ma'lumot bilan chizilgan.</sub></p>

Yangilash va o'chirish [pastda](#update), qo'lda o'rnatish [inglizcha README](README.md#by-hand) da.

<a id="features"></a>

## Imkoniyatlar

### 🔄 Eski versiyada qolib ketmaysiz
- Node.js, PHP (Composer), Python, Go va Ruby loyihalari hamda WordPress plaginlaridagi eskirgan, zaifligi ma'lum paketlarni topadi, ishlab turgan Docker va Podman konteynerlari ichida ham.
- Ubuntu va Debian'ning kutayotgan xavfsizlik yangilanishlarini topadi. Avtomatik yangilanish o'chiq bo'lsa yoki ishlamay qolsa, aytadi.
- Tizim, PHP, Node.js, bazalar va framework'larni qo'llab-quvvatlash qachon tugashini aytadi.
- Yangilangan, lekin hali eski kodda ishlayotgan servislarni va restart kutayotgan yadroni payqaydi.
- Xavfsiz versiyani, biror narsa buzilish xavfini va nusxalanadigan tayyor buyruqni beradi. Siz bajarib, **Qildim** ni bosasiz, u qayta tekshiradi.

### 🛡 Hujumdan ogohlantiradi
- 🔴 Ko'p xato urinishdan keyin kirilsa: kimdir parolni topgan bo'lishi mumkin.
- 🔴 Reverse yoki bind shell tashqi manzilga ulangan bo'lsa.
- 🔴 Paketingizdagi zaiflikdan hujumchilar hozir foydalanayotgan bo'lsa.

### 👥 Serverga kim kirgan
- SSH orqali yangi joydan har kirishda xabar: user, manzil, usul va vaqt.
- `/kim` oxirgi 3 kunda kim kirganini va kim urinib, kira olmaganini ko'rsatadi.
- Bitta tugma manzilning davlati, shahri, provayderi, tarmog'i va whois ma'lumotini ochadi.

### 🚨 Kim hujum qilyapti
- Kimdir SSH parolini terayotganida xabar: manzil, davlat, shahar, provayder, necha marta uringani va kira olgan-olmagani.
- Ko'p manzil birga hujum qilsa, har biri oz-ozdan urinsa ham, bitta hujum deb ko'radi va bitta xabar yozadi.
- Chatni to'ldirmaydi: serveringizda odatda qancha urinish bo'lishini 3 kunda o'rganadi, keyin faqat odatdagidan ancha ko'p bo'lsa yozadi. Qolgani haftalik hisobotda sanaladi. SSH'ga faqat kalit bilan kirilsa, parol terish zararsiz, shuning uchun jim turadi.
- Tugmalar: xarita, whois, qurilma turi (Shodan), boshqalarning shikoyatlari (AbuseIPDB) va bloklash. Sozlamada `shodan = true` qilsangiz, router, kamera, server yoki VPN'ga o'xshashini xabarning o'zi aytadi.

### 🕵️ Kimdir kirib olganining izlari
- Serverga kira oladigan yangi user, yangi admin huquqi, root bilan teng ikkinchi user.
- Yangi SSH kalit, o'zgargan `sudoers` fayli yoki crontab.
- `/tmp` dan ishlayotgan dastur va veb-server ochgan shell.
- SSH'dan emas, server konsolidan kirish.
- Hech qaysi paketga tegishli bo'lmagan yangi servis yoki cron fayli va har bir dasturga yuklanadigan kutubxona (`/etc/ld.so.preload`).

### ⛔ Telegram'dan bloklash
- Manzilni bitta tugma bilan 1 soat, 1 kun yoki 7 kunga bloklaysiz, blokdan ham shunday chiqarasiz.
- Ochiq portni tugma bilan yoki raqamini yuborib yopasiz va qayta ochasiz. Dastur to'xtamaydi, SSH porti hech qachon yopilmaydi.
- O'z manzillaringiz alohida ro'yxatda turadi, ularni hech kim bloklay olmaydi.
- Serverda o'zingiz yoqmaguningizcha o'chiq.

### 🔌 Portlar nazorati
- Qaysi port hammaga, ichki tarmoqqa yoki faqat serverning o'ziga ochiqligini va uni qaysi dastur ochganini ko'rsatadi.
- Yangi port ochilsa aytadi, Docker UFW'ni chetlab ochgan bo'lsa ham.
- Hammaga ochiq baza, panel, AI xizmati va Docker API haqida ogohlantiradi.

### 🔑 SSH va maxfiy fayllar
- Parol bilan kirish (root uchun ham) va parolsiz akkauntlar.
- Nginx, Apache yoki Caddy saytlaringiz hammaga berib yuborayotgan `/.env`, `/.git` va zaxira nusxalar.

### 💾 Sayt to'xtab qolmasidan oldin
- To'lib qolayotgan disk: joyi ham, fayllar soni ham. Ko'p gigabayti bo'sh katta disk bekorga bezovta qilmaydi.
- Saytingizning (Nginx, Apache, Caddy) vaqtida yangilanmagan sertifikati.

### 💬 Tushunarli xabarlar
- O'zbekcha yoki inglizcha. 🔴 bugun, 🟡 shu hafta, ⚪ shoshilmasa bo'ladi.
- 0 dan 100 gacha ball, har kuni yangiliklar, har hafta va har oy hisobot.
- Tugmalar: buyruqlarni olish, ertaga eslatish, sizga aloqasi yo'g'ini yashirish.
- Tekshirib bo'lmagan narsa "noma'lum" deyiladi, "yaxshi" emas.

<p>
  <img src="assets/uz/screenshots/login.png" alt="Ko'p xato urinishdan keyin kirish" width="49%">
  <img src="assets/uz/screenshots/address.png" alt="Manzil haqida" width="49%">
  <img src="assets/uz/screenshots/package.png" alt="Xavfli paket" width="49%">
  <img src="assets/uz/screenshots/ports.png" alt="Ochiq portlar" width="49%">
  <img src="assets/uz/screenshots/report.png" alt="Hisobot" width="49%">
  <img src="assets/uz/screenshots/block.png" alt="Manzilni bloklash" width="49%">
</p>

<a id="commands"></a>

## Buyruqlar

| Telegram'da | Nima qiladi |
|---|---|
| `/holat` | ball va ochiq ishlar |
| `/tekshir` | hozir tekshirish |
| `/port` | ochiq portlar va ularni kim ochgani, yopish va ochish |
| `/kim` | SSH orqali kim kirgan, kim urinib ko'rgan |
| `/ip 203.0.113.5` | bitta manzil haqida hammasi |
| `/blok` | bloklangan va hech qachon bloklanmaydigan manzillar |
| `/yashirin` | siz yashirgan topilmalar |
| `/til` | o'zbekcha yoki inglizcha |

| Serverda | Nima qiladi |
|---|---|
| `sudo serverqalqon scan` | bir marta tekshirib, terminalda ko'rsatadi |
| `sudo serverqalqon setup --new-code` | egasini ulash uchun yangi kod |
| `sudo serverqalqon setup --new-token` | boshqa bot tokeni |
| `sudo serverqalqon setup --blocking on` | bloklashni yoqish yoki `off` bilan o'chirish |
| `sudo serverqalqon blocking clear` | hammani blokdan chiqarish, yopilgan portlarni ochish |

<a id="blocking"></a>

## Manzilni bloklash, portni yopish

Boshida o'chiq. Yoqish uchun serverda (`nftables` kerak):

```sh
sudo serverqalqon setup --blocking on
```

U siz ishlaydigan manzillarni so'raydi, ularni keyin bloklab bo'lmaydi. Shundan keyin Telegram'dagi manzil kartasida tugmalar chiqadi: 1 soat, 1 kun yoki 7 kunga bloklash, blokdan chiqarish, hech qachon bloklamaslik. `/blok` ikkala ro'yxatni ko'rsatadi, `/ip 203.0.113.5` istalgan manzilni ochadi.

- Blok o'sha manzildan keladigan yangi ulanishlarga hamma portni yopadi, Docker portlarini ham. Ichkariga kirib bo'lgan odam ichkarida qoladi, uni chiqarish tartibi xabarda yoziladi.
- `/port` da hammaga ochiq har bir portning tugmasi bor. `/port 6379` yoki faqat raqamning o'zi bitta port haqida so'raydi. Yopilgan port o'zingiz ochguningizcha yopiq turadi, serverning o'zi, konteynerlari va sizning manzillaringiz undan foydalanaveradi.
- `nftables` da o'zining alohida jadvalini ishlatadi, UFW, Docker va fail2ban qoidalariga tegmaydi.
- Xato bloklab qo'ysangiz: `sudo serverqalqon blocking clear` yoki `--blocking off`. SSH ochilmasa, provayder konsolidan kiring.

## Nimani ko'rmaydi

- Ba'zan bekorga ogohlantiradi, ba'zan nimanidir o'tkazib yuboradi. Buni kamaytirish mumkin, nolga tushirib bo'lmaydi.
- O'zingiz yozgan koddagi xatolar (masalan, SQL injection) topilmaydi. Bu pentest o'rnini bosmaydi.
- 100 ball "server xavfsiz" degani emas. U "tekshirilgan joyda muammo topilmadi" degani.
- Root olgan hujumchi botni o'chirishi yoki aldashi mumkin. Docker yoki hosting paneli orqali kirish va shifrlangan tunnel ichidagi shell ko'rinmaydi.
- Telegram'dagi bot chatlari end-to-end shifrlanmagan.
- Tekshirilmaydi: Java loyihalari, to'xtatilgan konteynerlar, root'ga tegishli bo'lmagan Podman konteynerlari, konteyner ichidagi saytlarning maxfiy fayllari. To'liq ro'yxat: [xavfsizlik modeli](docs/SECURITY-MODEL.md#what-the-collector-may-miss) (inglizcha).
- ServerQalqon sertifikatlanmagan. O'zbekistonda davlat organlari va muhim axborot infratuzilmasi uchun himoya vositalari majburiy sertifikatlanadi (O'RQ-764, 19-modda), shuning uchun u ular uchun mo'ljallanmagan.

## Nima qilmaydi

- Hech narsani o'zgartirmaydi: yangilamaydi, sozlama va servislarga tegmaydi. Yagona istisno bloklash, u boshida o'chiq.
- Bulut ham, markaziy server ham yo'q: bot sizniki, serveringizda ishlaydi.
- Ochiq port yo'q: ServerQalqon'ga tashqaridan hech kim ulana olmaydi.
- Telegram'dan yuborilgan buyruq serverda bajarilmaydi.

## Serverdan nima chiqadi

| Qayerga | Nima ketadi |
|---|---|
| O'zingizning Telegram botingiz | serverga o'zingiz bergan nom, loyiha, paket va konteyner nomlari, papkalar, port raqamlari, kirgan yoki urinib ko'rganlarning user nomi va IP manzili |
| OSV (osv.dev) | paket nomi va versiyasi |
| npm, PyPI, Packagist, RubyGems, proxy.golang.org | yangilash kerak bo'lgan paketning nomi, PyPI'ga yangi versiyasi ham |
| api.wordpress.org | WordPress plagin va mavzularingizning nomi |
| EPSS (first.org) | CVE raqamlari |
| RIPEstat (ripe.net) | IP manzil: siz tugmasini bossangiz, `/ip` yozsangiz yoki u SSH parolini terayotgan bo'lsa |
| Shodan InternetDB (shodan.io) | o'sha IP manzil, faqat sozlamaning `[lookup]` bo'limida `shodan = true` qilsangiz; notijorat foydalanish uchun bepul |
| CISA KEV, endoflife.date, GitHub | hech narsa, tayyor ro'yxat yuklab olinadi |

Ichki paketlaringiz nomi hech qayerga ketmasligi uchun sozlamada `private_scopes` bor. Xabar va so'rovlarga parol, fayl mazmuni va server manzili yozilmaydi. Lekin har qanday sayt kabi, bu xizmatlar ham so'rov qaysi manzildan kelganini ko'radi. Loyiha papkasi domeningiz nomi bilan atalgan bo'lsa, u nom Telegram'ingizga boradi.

<a id="security"></a>

## Xavfsizlik

Ikki jarayon bor. Internetga chiqadigani root emas. Root bo'lib ishlaydigani internetga chiqmaydi, parametr olmaydi va faqat o'qiydi. Bloklash yoqilsa, uchinchi jarayon ishlaydi, u ham root emas. Har biri buzilsa hujumchi nima olishi [xavfsizlik modelida](docs/SECURITY-MODEL.md) yozilgan. Zaiflik topsangiz: [SECURITY.md](SECURITY.md).

## FAQ

**fail2ban o'rnini bosadimi?** Yo'q. ServerQalqon hech kimni o'zi bloklamaydi. fail2ban shovqinni to'xtatadi, ServerQalqon esa kim kirganini va nima ochiqligini aytadi.

**Paketlarimni o'zi yangilaydimi?** Yo'q. Buyruqni ko'rsatadi, qarorni siz qilasiz: yangilanish saytni buzishi mumkin.

**Og'irmi?** Sinovimizda tekshiruvlar orasida 22 MB atrofida xotira oldi. systemd har qismni 300 MB dan, botni protsessorning chorak qismidan oshirmaydi.

**Bitta botdan bir necha kishi foydalana oladimi?** Bitta bot bitta egasi va bitta server uchun. Begonalarga javob bermaydi.

**Telegram'imni o'g'irlashsa-chi?** Topilmalaringizni ko'radi, bloklash yoqilgan bo'lsa, siz himoyalamagan manzillarni bloklay va 22 dan boshqa portlarni yopa oladi. Serverda hech narsa ishga tushira olmaydi. Telegram'da ikki bosqichli tekshiruvni yoqing.

<a id="update"></a>

## Yangilash va o'chirish

Yangilash: o'rnatish buyrug'ini qayta ishga tushiring. Sozlama, token va baza saqlanadi.

```sh
sudo apt remove serverqalqon   # servislar to'xtaydi, sozlama va baza qoladi
sudo apt purge serverqalqon    # sozlama, token, baza va user o'chadi
```

O'chirilgandan keyin ham token Telegram'da ishlayveradi: @BotFather'da `/revoke` qiling.

## Hissa qo'shish

[Qanday yordam berish](CONTRIBUTING.md) · [Reja](ROADMAP.md) · [O'zgarishlar](CHANGELOG.md) · [Sinov muhiti](lab/README.md) · [Xavfsizlik siyosati](SECURITY.md) (inglizcha)

## Litsenziya

[MIT](LICENSE) © 2026/2027 Omadbek Xusanboyev (oultris)

---

Muallif: **oultris** · [GitHub](https://github.com/Yescrypt) · [LinkedIn](https://www.linkedin.com/in/oultris) · [Telegram](https://t.me/oultris_agent) · [Telegram kanal](https://t.me/CyberVakansiya)
