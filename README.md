# Mutolaaxona sayti

Bu papka saytning o‘zi. Netlify’ga to‘g‘ri joylansa, kutubxonachi qilgan har bir o‘zgarish hamma qurilmada ko‘rinadi.

```
index.html                      sahifa (o‘quvchilar va kutubxonachi paneli)
netlify/functions/library.mjs   server qismi: umumiy baza, parolni tekshirish, PDF havolalari
404.html, _redirects            xato sahifasi va yopiq fayllar ro‘yxati
netlify.toml, package.json      Netlify o‘qiydigan sozlamalar
deploy.bat, deploy.sh           terminal orqali joylash (2-usul)
```

## Muhim

Papkani Netlify’ga **sudrab tashlash yetarli emas**. Shunda sahifa ochiladi, lekin Netlify server qismini ishga tushirmaydi: kutubxonachi paneli yopiq turadi va baza umumiy bo‘lmaydi. Quyidagi ikki usuldan biri kerak.

## 1-usul: GitHub orqali (terminal kerak emas)

1. github.com → **New repository** → nom bering (masalan `mutolaaxona`) → **Private** → **Create repository**.
2. Ochilgan sahifada **uploading an existing file** havolasini bosing.
3. Shu papka **ichidagi** hamma narsani sudrab tashlang: `index.html`, `404.html`, `_redirects`, `netlify.toml`, `package.json`, `package-lock.json` va `netlify` papkasi. Papkaning o‘zini emas, ichidagilarni. **Commit changes** ni bosing.
4. app.netlify.com → **Add new project** → **Import an existing project** → **GitHub** → shu repozitoriyni tanlang → **Deploy**. Sozlamalarga tegmang.
   Eski saytingiz manzilini saqlamoqchi bo‘lsangiz: o‘sha saytda **Project configuration → Build & deploy → Link repository**.

## 2-usul: terminal orqali

Kompyuterda Node.js bo‘lishi kerak (nodejs.org).

- Windows: `deploy.bat` ni ikki marta bosing.
- macOS / Linux: `sh deploy.sh`

Birinchi marta brauzer ochilib, Netlify’ga kirishni so‘raydi, keyin “Create & configure a new project” ni tanlang.

## Birinchi ishga tushirish

1. Saytni oching, logoni uch marta bosing, parolni kiriting (boshlang‘ich parol: `kitobchi123`).
2. Maktab ro‘yxati (168 o‘quvchi va 49 ustoz) allaqachon ichida: **Kitob berish** bo‘limida ismni yoza boshlasangiz chiqadi. Hech narsa yuklash kerak emas.
3. **Kitoblar ham ichida:** “Umumiy kitoblar” ro‘yxatidagi 1518 nomdagi 7316 nusxa. Kitob berishda nomini yoza boshlang — kirillcha yozsangiz ham, lotincha yozsangiz ham topadi (`matematika` → «Математика») va bo‘sh turgan nusxani o‘zi tanlaydi.
4. Yangi kelgan kitob **Kitoblar → Kitob qo‘shish** orqali kiritiladi. Har bir nusxaning raqami majburiy.
5. **O‘quvchilar** bo‘limida hamma o‘quvchi ro‘yxat bo‘lib turadi: ism ustiga bosilsa, qo‘lidagi kitoblari chiqadi, belgilab bir bosishda qaytarib olish mumkin.

Ro‘yxatlar server qismining ichida turadi (`netlify/functions/library.mjs`), sahifaning o‘zida emas. Yangi odam **Kitobxonlar → Kitobxon qo‘shish** orqali qo‘shiladi.

### O‘quvchilar kitobni o‘zi band qiladi (bron)

1. **Kodlar.** Ro‘yxatdagi 168 o‘quvchi va 49 ustozning kodlari tayyor: ular `mutolaaxona-kodlar.pdf` faylida (sinfma-sinf, kesib tarqatiladigan bo‘laklar) va server qismining ichida turadi, shuning uchun sayt joylangan zahoti ishlaydi. Keyin qo‘shilgan odamga kodni panel o‘zi beradi. Bo‘laklarni qayta chiqarish kerak bo‘lsa: **O‘quvchilar** bo‘limida sinfni tanlang va **Kodlarni chop etish** ni bosing.
2. **O‘quvchi kiradi.** Saytda **Kirish** → kitobxon raqami va kod. Brauzer uni 90 kun eslab qoladi. `s146` yoki `146` deb yozsa ham tushunadi.
3. **Band qilish.** Kitob yonidagi **Band qilish** tugmasi. Avval sayt **kitob necha kunga kerakligini** so‘raydi: 7, 14, 21, 30 kun yoki o‘zi yozgan son (1 dan 60 gacha). Kitob javonda bo‘lsa, darhol shu o‘quvchi uchun olib qo‘yiladi va 3 kun kutadi. Hammasi berilgan bo‘lsa, o‘quvchi navbatga yoziladi va kitob qaytishi bilan unga o‘tadi. **Kitoblarim** sahifasida qo‘lidagi kitoblari, bronlari va ballari turadi; so‘ralgan muddatni o‘sha yerda **Muddatni o‘zgartirish** tugmasi bilan almashtirsa bo‘ladi (navbatdagi o‘rni saqlanadi).
4. **Kutubxonachi.** Yangi bron tushganda panelda xabar chiqadi va **Bronlar** bo‘limida (Alt+B) son paydo bo‘ladi. Kitobni bron javoniga qo‘ying. Har bir bron yonida o‘quvchi **so‘ragan muddat** yozilgan. O‘quvchi kelganda **Berish** ni bosing: ism ham, nusxa ham, so‘ralgan kunlar soni ham tayyor turadi, Enter bosilsa bo‘ldi. Muddatni kutubxonachi istagancha o‘zgartira oladi: oxirgi so‘z uniki.
5. **Muddat.** 3 kun ichida olib ketilmasa, bron o‘zi bekor bo‘ladi va kitob navbatdagi kishiga o‘tadi yoki javonga qaytadi.

Qoidalar: bir kishida bir vaqtda ko‘pi bilan 2 ta bron; muddati o‘tgan kitobi bor kishi band qila olmaydi; qo‘lida turgan kitobni qayta band qilib bo‘lmaydi. Raqamlarni o‘zgartirish: `netlify/functions/library.mjs` va `index.html` ichidagi `HOLD = { limit: 2, shelfDays: 3, …, minDays: 1, maxDays: 60 }` (ikkalasida bir xil bo‘lsin). `maxDays` — o‘quvchi so‘rashi mumkin bo‘lgan eng uzun muddat.

Kodni unutgan o‘quvchi: **O‘quvchilar** (yoki **Kitobxonlar**) → ismi → kartaning pastida kodi ko‘rinadi, shuni aytib bersangiz bo‘ldi. O‘zgartirish kerak bo‘lsa: **Kodni o‘zgartirish** bosilib, 6 ta raqamli yangi kod yoziladi (masalan, o‘quvchi o‘zi tanlagani; `111111` yoki `123456` kabi oson kodlar olinmaydi), yoki **Yangi kod** (ikki marta bosiladi) tasodifiy kod beradi. Ikkala holda ham eski kod ishlamay qoladi va o‘quvchi hamma qurilmada qaytadan kiradi.

Kodlar faqat kutubxonachiga ko‘rinadi, sayt ularni hech kimga yubormaydi. Bitta o‘quvchiga 5 marta xato kod yozilsa, keyingi har bir urinish oldidan 2 daqiqa (xatolar ko‘paysa undan ham uzoq) kutiladi. Bloklanib qolgan o‘quvchiga **Yangi kod** bersangiz, darhol kira oladi. **Zaxira fayli ichida kodlar bor**, uni hech kimga bermang.

O‘quvchi band qilayotgan paytda kutubxonachi panelda ishlayversa ham, hech narsa yo‘qolmaydi va hech narsani qaytadan qilish kerak emas: server ikkalasini birlashtiradi. Agar kutubxonachi oxirgi nusxani boshqa odamga berib yuborgan bo‘lsa, band qilgan o‘quvchi navbatda birinchi bo‘lib qoladi.

### Yangi imkoniyatlar (kitobxonlar uchun)

- **Bosh sahifa.** Mehmonga: katta sarlavha, aylanib turadigan besh kitob va kutubxona raqamlarda. Kirgan kitobxonga: salomlashuv, shu oyda o‘qilgani va maqsad, qo‘lidagi kitoblar, **Siz uchun tavsiya** (sinfdoshlari o‘qiyotgan va javonda turgan kitoblar) hamda **Tanlangan kitoblar**.
- **Muddatni uzaytirish.** Qo‘lidagi kitob yonida **Muddatni uzaytirish** → necha kun kerakligini tanlaydi (1–14) → so‘rov kutubxonachiga boradi. Muddati o‘tgan, navbati bor yoki allaqachon 2 marta uzaytirilgan kitob uchun so‘rab bo‘lmaydi.
- **Bildirishnomalar (qo‘ng‘iroqcha).** Kitob olib qo‘yilgani, muddat ertaga tugashi yoki o‘tgani, so‘rovga javob, bron bekor bo‘lgani va sinf topshirig‘i shu yerda ko‘rinadi.
- **Kitoblarim → Sozlamalar.** Oylik o‘qish maqsadi, **kodni o‘zi almashtirish** (hozirgi kod so‘raladi) va sahifa foni naqshi.
- **Reyting.** Davr: hamma vaqt, shu o‘quv yili, shu oy. Kirgan o‘quvchiga o‘z o‘rni ko‘rsatiladi. Kitobxonlarga House yozilgan bo‘lsa, **Houselar** reytingi ham chiqadi.
- **Tillar:** UZ, EN, RU (tepadagi tugmalar).

### Kitob bo‘limlari

- Har bir kitob bitta bo‘limda: O‘zbek adabiyoti, Jahon adabiyoti, Ingliz tilida o‘qish, Bolalar kitoblari, Cambridge va imtihonga tayyorgarlik, Maktab darsliklari, Tillar va lug‘atlar, Tarix va tarjimai hol, Din va ma’naviyat, Davlat, huquq va jamiyat, Fan va shaxsiy rivojlanish, Sport, san’at va musiqa, Boshqa.
- Ro‘yxatdagi 1518 kitob allaqachon bo‘limlarga ajratilgan.
- **O‘quvchilar:** bosh sahifada har bo‘lim uchun alohida plitka; **Kitoblar** sahifasida bo‘lim tugmalari, **Tartib** (A–Z, ko‘p o‘qilgan, javonda ko‘p, avval yangilari) va har kitob yonida bo‘lim belgisi.
- Bo‘limlar sahifaning o‘zida ham bor, shuning uchun server qismi eski bo‘lsa ham ko‘rinadi.
- **Panelda qizil ogohlantirish** chiqsa (“server qismi bu sahifadan eskiroq”), demak Netlify’ga faqat `index.html` yangilangan: butun papkani `netlify` papkasi bilan birga qaytadan joylang.
- **Kutubxonachi:** **Kitoblar** bo‘limida bo‘lim bo‘yicha saralash; kitob ochilganda uning ma’lumotlari oynasida **Bo‘lim** menyusi bor (Saqlash bosilganda o‘zgaradi, Faoliyat jurnaliga yoziladi). Yangi kitob qo‘shishda bo‘lim tanlash majburiy.

### ISBN

- Kitob qo‘shishda, kitob berishdagi “yangi kitob” oynasida va kitobni tahrirlashda **ISBN** maydoni bor (ixtiyoriy). Chiziqcha va bo‘shliq farqi yo‘q; noto‘g‘ri ISBN qabul qilinmaydi.
- **Kitob berishda** ISBN skanerlansa yoki yozilsa, o‘sha nashrning javondagi barcha nusxalari ro‘yxat bo‘lib chiqadi: qo‘ldagi nusxani raqami bo‘yicha tanlang. Ro‘yxatda yo‘q ISBN bo‘lsa, sayt kitob nomi va muallifini internetdan (Open Library, Google Books) topishga harakat qiladi.
- Kitob berishdagi maydon “raqam, nom yoki ISBN” deb so‘raydi; ro‘yxatdagi har bir nusxa yonida nashrning ISBN raqami turadi.
- O‘quvchi bron qilayotganda oynada ISBN va javondagi bo‘sh nusxalar raqamlari ko‘rinadi. Nusxa olib qo‘yilgach xabarda, qo‘ng‘iroqchada, “Mening kitoblarim”da va paneldagi Bronlar bo‘limida aynan shu nusxa raqami va ISBN yoziladi: “Kitob nomi” (nusxa K12-03, ISBN 978…) siz uchun olib qo‘yildi.
- Bir xil nomli, lekin ISBN boshqa bo‘lgan kitob alohida nashr sifatida saqlanadi. Kitoblar, Kitob qaytarish va Kitoblar ro‘yxatida ISBN bo‘yicha qidirish mumkin.

### Houselar

- Maktabning 2026-2027 ro‘yxati bo‘yicha har bir o‘quvchi o‘z house’ida: **Abdurauf Fitrat**, **Abdulla Qodiriy**, **Mahmudxo‘ja Behbudiy**, **Cho‘lpon** (42 + 42 + 41 + 42, sardorlar bilan). Ro‘yxat faqat serverda turadi, sahifa ichida ismlar yo‘q.
- **Reyting**da to‘rtta bo‘lim: O‘quvchilar, **Sinflar** (5–11-sinflar doim ko‘rinadi, har birida “nechtadan nechtasi o‘qiyapti”), **Houselar**, **O‘qituvchilar**.
- **Reyting → Houselar**: to‘rttala house doim ko‘rinadi — ball, o‘qilgan kitoblar, kitobxonlar, o‘quvchilar soni va har bir o‘quvchiga to‘g‘ri keladigan ball. House ustiga bosilsa, shu house kitobxonlari chiqadi. Bosh sahifada **Houselar bellashuvi** (shu o‘quv yili) turadi.
- House’ni o‘zgartirish yoki ro‘yxatda yo‘q o‘quvchiga yozish: panel → **Kitobxonlar → Ma’lumotni tahrirlash → House**. Ro‘yxat bir marta qo‘yiladi, keyin kutubxonachi o‘zgartirgani saqlanadi.

### Mutolaa lentasi

- Kirgan kitobxonning bosh sahifasida, o‘ng ustunda. Postlarni hech kim yozmaydi: kitob **berilganda** va **o‘qib qaytarilganda** sayt o‘zi post chiqaradi (oxirgi 30 kun). Tashqi sun’iy intellekt xizmati ishlatilmaydi, shuning uchun pul ham, kalit ham kerak emas.
- Post tepasida kitobxonning ismi, sinfi va house’i; ustiga bosilsa **profili** ochiladi: ballari, hozir qo‘lidagi va yaqinda o‘qigan kitoblari.
- **Yurakcha** — yoqdi. Rasmga ikki marta bosish ham ishlaydi. Yoqtirish uchun saytga kirgan bo‘lish kerak.
- Lentada ko‘rinishni istamagan kitobxon **Kitoblarim → Sozlamalar → “Kitoblarim mutolaa lentasida ko‘rinsin”** ni o‘chiradi.

### Ballar

- Kitob **olinganda darhol +5 ball**. O‘qib qaytarilsa (kamida bir kun o‘quvchida turgan bo‘lsa) **yana 10**, o‘z vaqtida qaytarilsa **yana 5**. Har bir kitob bir kishi uchun bir marta hisoblanadi.
- Kitob **shikastlangan holda** qaytsa (kutubxonachi qaytarishda holatini “Shikastlangan” deb belgilasa, berilganda esa shikastlanmagan bo‘lsa) **−3 ball**. Jami ball noldan pastga tushmaydi.
- Kutubxonachi panelida kitob berilganda ham, qaytarilganda ham necha ball qo‘shilgani yoki olib tashlangani yozib chiqadi.

### Profil rasmi

- Saytga kirgan kitobxon o‘z rasmini qo‘ya oladi: lenta tepasidagi birinchi doiracha (**Siz**) yoki **Kitoblarim** sahifasi → **Rasm qo‘yish**. Rasm doira shaklida hamma joyda ko‘rinadi: tepada, lentada, profilda, reytingda.
- Rasmlarni **faqat saytga kirganlar** ko‘radi; kirmagan odamga faqat bosh harflar ko‘rinadi.
- Noo‘rin rasmni kutubxonachi olib tashlaydi: panel → **Kitobxonlar** → o‘sha kitobxon → **Rasmni olib tashlash**. Har bir o‘zgarish **Faoliyat** jurnaliga yoziladi.
- Lentada **eng ko‘p yoqqan postlar tepada** turadi, qolganlari tasodifiy tartibda.

### Ustozlar: sinf topshirig‘i

Ustoz o‘z raqami va kodi bilan kirsa, menyuda **Sinf topshirig‘i** paydo bo‘ladi: kitob, muddat (1 hafta, 1 oy yoki sanalar) va sinflar tanlanadi. Shu sinf o‘quvchilari kitobni bosh sahifasida, **Kitoblarim**da va bildirishnomalarda ko‘radi. Ustoz faqat o‘zi bergan topshiriqni olib tashlay oladi.

### Yangi imkoniyatlar (kutubxonachi paneli)

- **Bronlar** bo‘limining tepasida **muddatni uzaytirish so‘rovlari**: **Tasdiqlash** yoki **Rad etish**. Qo‘ng‘iroqchada ham chiqadi.
- **Kitoblar** → kitob nomi bosilsa, tepada kitob ma’lumotlari oynasi ochiladi: **Nomi, Muallif, ISBN, Bo‘lim** — o‘zgartirib **O‘zgarishlarni saqlash** bosiladi (**O‘zgarishlarni bekor qilish** yoki Esc eski holatga qaytaradi). Har bir nusxa yonida **Tahrirlash** tugmasi: nusxa raqami (kitobga yozilgan raqam) va javonni o‘zgartirish; boshqa nusxada bor raqam qabul qilinmaydi. Pastda: **Hafta kitobi / Oy kitobi** (bosh sahifada chiqadi), **Muqova rasmini qo‘shish**, nusxani **Hisobdan chiqarish / Javonga qaytarish**. Hech qachon berilmagan kitobni **o‘chirish** mumkin; berilgan kitob tarixda qoladi.
- **Kitobxonlar** → ism: **Ma’lumotni tahrirlash** (ism, sinf, House), **A’zolikni to‘xtatish / tiklash**, hech narsa olmagan odamni **Ro‘yxatdan o‘chirish**, tarixdagi xato yozuvni **Olib tashlash**, **Saytni shu kitobxon nomidan ko‘rish** (kodsiz, sariq chiziq “Panelga qaytish” bilan).
- **Sinf topshirig‘i** (Alt+A): kutubxonachi ham topshiriq bera oladi va istalganini olib tashlaydi.
- **Faoliyat** (Alt+G): kim nima qilgani, eng yangisi tepada: berish, qaytarish, bron, so‘rovlar, kod almashtirish, tahrirlar. Qidirish va Excel fayli bor.
- **Ma’lumotlar:** **Excel: kitobxonlar, kodlar va o‘qish tarixi**, **Excel: kitoblar va nusxalar**, **Yangi o‘quv yili** (hamma sinf bittaga ko‘tariladi, eng yuqori sinf bitiradi: a’zoligi to‘xtaydi, tarixi qoladi; oldin zaxira faylini saqlang, ortga qaytarib bo‘lmaydi).

Excel fayli ichida kodlar bor, uni ham hech kimga bermang.

### Excel’dan yuklash (import)

- **Ma’lumotlar → Excel yoki CSV dan yuklash**: `.xlsx` (Excel, Google Sheets) yoki `.csv` fayl. Eski `.xls` bo‘lsa, Excel’da **Save As → Excel Workbook (.xlsx)** qilib saqlang.
- **Excel: to‘ldirib yuklash uchun bo‘sh shakl** — uchta varaq: *Odamlar*, *Kitoblar*, *Kimda qaysi kitob*, va yo‘riqnoma varag‘i.
- Varaq turi sarlavhalardan aniqlanadi (o‘zbekcha, ruscha, inglizcha): masalan *F.I.Sh, Sinf, House, Kitob nomi, Muallif, ISBN, Toifa, Inventar raqami, Javon, Berilgan sana, Qaytarish sanasi*. Bir qatorda ham o‘quvchi, ham kitob bo‘lsa — bu “kimda qaysi kitob” varag‘i.
- Yangi odamlarga keyingi raqam (S-…/T-…) va **o‘zining yangi kodi** beriladi: fayldagi kodlar hech qachon ishlatilmaydi. Varaq nomi *O‘qituvchilar* bo‘lsa, o‘qituvchi bo‘lib qo‘shiladi.
- Kitob ISBN yoki nomi bo‘yicha topiladi; yo‘q bo‘lsa yangi kitob qo‘shiladi. Nusxa raqamlari vergul bilan yoziladi yoki faqat soni; soni berilsa, raqamni kutubxona o‘zi beradi (`N12-01`…).
- **Import bosilmaguncha hech narsa o‘zgarmaydi**: oldin xulosa chiqadi — nechta yangi odam, kitob, nusxa, berilgan kitob, nima ro‘yxatda bor va qaysi qatorlar nima uchun o‘tkazib yuborildi. Bir faylni ikki marta yuklash hech narsani ikkilantirmaydi.

### Kitob raqamlari

Ro‘yxatdagi har bir nusxaga `K489-03` ko‘rinishidagi raqam berilgan: `489` — “Umumiy kitoblar” jadvalidagi tartib raqami (т/р), `03` — shu kitobning nechanchi nusxasi. Bu raqamlar kitoblarning o‘ziga yozilmagan, shuning uchun kitob berishda va qaytarishda nomi (yoki o‘quvchi ismi) bo‘yicha ishlash qulay. Jadvalda nomi bir xil yozilgan qatorlar bitta kitob qilib birlashtirilgan; 222-qatorda kitob nomi yo‘q, u kiritilmagan.

### Sayt allaqachon ishlab turgan bo‘lsa

Yangi fayllarni joylasangiz, bazadagi hech narsa o‘chmaydi: berilgan kitoblar, ballar va qo‘lda kiritilgan kitoblar joyida qoladi, ro‘yxatdagi kitoblar ularning yoniga qo‘shiladi. Agar biror kitobni oldin qo‘lda aynan shu nom bilan kiritgan bo‘lsangiz, ro‘yxatdagi nusxalar o‘sha kitobga qo‘shiladi (o‘zingiz kiritgan nusxalar ham qoladi).

Parolni almashtirish: Netlify’da **Project configuration → Environment variables → Add a variable**, kalit `DESK_PASSCODE`, qiymat — yangi parol. Keyin **Deploys → Trigger deploy**.

### PDF (elektron kitoblar)

Kitobga PDF faylni kutubxonachi qo‘lda biriktiradi; saytga kirgan kitobxonlar uni o‘qiy oladi.

**Qayerda turadi.** PDF fayllar **Supabase Storage**’da (yopiq ombor), qolgan hamma narsa (kitoblar, ballar, bronlar) avvalgidek Netlify’da. Supabase’ni ulash Netlify’dagi ma’lumotlarni **ko‘chirmaydi ham, o‘zgartirmaydi ham**: ular joyida qoladi.

**Bir martalik sozlash:**

1. supabase.com’da loyiha oching (yoki bor loyihani oling). Maslahat: kutubxona uchun **alohida loyiha** oching, chunki pastdagi “service” kalit shu loyihaning hamma narsasiga kira oladi.
2. Loyihada **Project Settings → API** (yoki **API Keys**): **Project URL** va **secret / service_role** kalitni nusxalab oling.
3. Netlify’da **Project configuration → Environment variables → Add a variable**:
   - `SUPABASE_URL` — Project URL (masalan `https://abcd1234.supabase.co`)
   - `SUPABASE_SERVICE_KEY` — secret / service_role kalit
   
   Bu kalitni hech qayerga, ayniqsa GitHub’ga yozmang. Faqat Netlify’da turadi, sahifaga hech qachon yuborilmaydi.
4. **Deploys → Trigger deploy**.

Ombor (`ebooks`) birinchi PDF yuklanganda o‘zi yaratiladi: yopiq, faqat PDF, bitta fayl 50 MB gacha.
(Agar yuklashda Supabase “apikey” so‘rasa, qo‘shimcha `SUPABASE_PUBLISHABLE_KEY` (publishable / anon kalit) qo‘shing; odatda kerak emas.)

**Kutubxonachi:** panel → **Kitoblar** → kitob nomini bosing → **PDF (elektron kitob) qo‘shish**. Fayl brauzerdan to‘g‘ridan-to‘g‘ri omborga yuboriladi (foizi ko‘rinib turadi). Keyin shu yerda **PDFni ochish**, **PDFni almashtirish** (eski fayl o‘chadi) va **PDFni olib tashlash** (ikki marta bosiladi) bor. Kitob nomi yonida **PDF** belgisi turadi. Har bir o‘zgarish **Faoliyat** jurnaliga yoziladi.
Fayl faqat **ro‘yxatdagi kitobga** biriktiriladi: kitob avval **Kitob qo‘shish** orqali kiritilgan bo‘lishi kerak.

**Kitobxon:** **Kitoblar** sahifasida PDF bor kitobda **PDF** belgisi va **PDF o‘qish** tugmasi chiqadi (kirmagan odamga “PDF o‘qish uchun kiring”). Yuqorida **Elektron kitoblar (PDF)** filtri bor. PDF yangi oynada ochiladi.

Bilib qo‘ying:
- PDFni faqat **kirgan kitobxonlar** va kutubxonachi ochadi. Ochish havolasi 10 daqiqa ishlaydi va har safar yangidan beriladi; omborning o‘zi yopiq.
- To‘xtatilgan a’zo PDF o‘qiy olmaydi.
- Brauzerning PDF ko‘rsatgichi “yuklab olish” tugmasiga ega: o‘qigan odam faylni saqlab olishi mumkin, buni to‘sib bo‘lmaydi. Faqat tarqatishga huquqingiz bor kitoblarni qo‘ying.
- Supabase bepul tarifida jami 1 GB joy bor.
- Zaxira fayli (**Ma’lumotlar → Zaxira faylini saqlash**) PDF fayllarning o‘zini emas, faqat qaysi kitobda PDF borligini saqlaydi.

### Toifalar va kitob berish qoidalari

**Toifalar:** o‘quvchi, o‘qituvchi va xodim (kutubxona va maktab xodimlari, raqami `X-01`, `X-02`…). Xodimga lavozim yozish mumkin (masalan «Kutubxonachi»). Odamning toifasini «Ma’lumotlarni tahrirlash»da o‘zgartirsa bo‘ladi, raqami va kirish kodi o‘zgarmaydi. Reytingda har toifaning o‘z bo‘limi bor: O‘quvchilar, Sinflar, Uylar, O‘qituvchilar, Xodimlar.

**Qoidalar:** Kitob berish → «Kitob berish qoidalari» → «O‘zgartirish». Odatiy muddat, eng uzun muddat (0 = cheklov yo‘q), uzaytirish kunlari va soni, bron javonda necha kun turishi, bir kishining bronlari soni va bron qilishda so‘rash mumkin bo‘lgan eng uzun muddat. Qoidalar kutubxona bilan birga serverda saqlanadi. Kitob berishda tezkor tugmalar: 7 va 14 kun, 1, 3, 6 oy, 1 yil, o‘quv yili oxirigacha (31-may), yoki istalgan sana.

### Kutubxona fondi: umumiy fond va beg‘araz berilgan kitoblar

Kitoblar maktabning ikki ro‘yxatidan olingan va saytda alohida ko‘rinadi:

- **Umumiy fond** (“Umumiy kitoblar”, 31.05.2026 holatiga): 1571 qator, 7545 dona. Nusxa raqami `K<qator>-<nusxa>` (masalan `K489-03`).
- **Beg‘araz berilgan kitoblar** (noyabr 2026 hisoboti, 30.11.2026): 1279 qator, 7597 dona. Nusxa raqami `B<qator>-<nusxa>`, qator raqami noyabr hisobotidagi tartib bo‘yicha.
- Har bir kitobda **nashr turi** bor (ro‘yxatdagi “Nashrlar nomi” ustuni): badiiy adabiyot (kirill/lotin), Cambridge darsliklari, ingliz tilidagi adabiyot, o‘quv qo‘llanmalar, mahalliy darsliklar, siyosiy adabiyotlar, elektron darsliklar.
- «Kitoblar» sahifasining tepasida **«Kutubxona fondi»** jadvali bor: har bir nashr turidan umumiy fondda va beg‘araz fondda necha dona va necha nom kitob borligi, jami. Qatorni yoki fond kartasini bossangiz, ro‘yxatda faqat o‘sha kitoblar qoladi. Har bir kitob ostida uning turi va qaysi fonddan necha dona ekani yozilgan.
- Kutubxonachi kitob qo‘shganda yoki tahrirlaganda nashr turini va yangi nusxalar fondini tanlaydi. Fondi tanlanmagan nusxalar «Ro‘yxatlardan tashqari» bo‘lib ko‘rinadi.
- Ro‘yxat kelishidan oldin qo‘lda kiritilgan nusxa beg‘araz ro‘yxatida xuddi shu nomdagi kitobga to‘g‘ri kelsa, ikki marta sanalmaydi: u beg‘araz fondiga qo‘shiladi.
- Yangi oy hisobotini qo‘shish uchun ro‘yxat `netlify/functions/library.mjs` dagi `BEGARAZ` / `CATALOG` ga yoziladi va `FUND_SEED` bittaga oshiriladi: yetishmagan kitob va nusxalar qo‘shiladi, hech narsa o‘chirilmaydi.

### Onlayn kitoblar (kitobxonlar ulashadigan PDF kitoblar)

Saytda «Onlayn» bo‘limi bor: unda kutubxonaning PDF kitoblari, audiokitoblar va kitobxonlar ulashgan kitoblar bir joyda, alohida javonlarda turadi (filtr: Hammasi / Kutubxona elektron kitoblari / Kitobxonlar ulashgan / Audiokitoblar). Har qanday kirgan kitobxon «Kitob qo‘shish» tugmasini bosib PDF faylni tanlaydi (yoki sudrab tashlaydi), nomi, muallifi, janri, tili, yili va qisqa tavsifini yozadi, «bu kitobni ulashishga haqqim bor» belgisini qo‘yib kutubxonachiga yuboradi. Fayl 50 MB gacha, sahifalar soni o‘zi sanaladi.

- Kitob darhol hammaga chiqmaydi: avval kutubxonachi panelidagi «Onlayn kitoblar» bo‘limiga tushadi (yonida kutayotganlar soni). Kutubxonachi kitobni ochib ko‘radi, keyin «Ochiq qilish» yoki «Rad etish» (sababini yozsa bo‘ladi, kitobxon uni ko‘radi). Ochiq kitobni «Javondan olish» yoki butunlay «O‘chirish» mumkin. Kutubxonachi o‘zi ham kitob qo‘sha oladi, u darhol ochiq bo‘ladi.
- Kitobxon o‘z kitoblarini «Men ulashgan kitoblar»da ko‘radi: kutilmoqda / ochiq / qabul qilinmadi. Kutayotgan yoki rad etilgan kitobini qaytarib olishi mumkin.
- Onlayn kitoblarni (PDF, audiokitob va ulashilgan kitoblar) saytga kirmagan mehmon ham o‘qiy va tinglay oladi; sayt ichidagi o‘quvchida ochiladi (qolgan sahifa eslab qolinadi, internetsiz ham ochiladi). Qidiruv va janr bo‘yicha saralash bor.
- Cheklovlar: bir kitobxonda bir vaqtda 5 tadan ortiq kutayotgan kitob bo‘lmaydi, kuniga 10 tagacha.
- Fayllar o‘sha `ebooks` bucket’ida (`online-….pdf`) saqlanadi, Supabase sozlamasi PDF kitoblar bilan bir xil.
- **Muhim:** mualliflik huquqi bilan himoyalangan kitoblarni ochiq qilmang. Faqat erkin tarqatiladigan (mualliflik muddati o‘tgan, muallif ruxsat bergan yoki o‘quvchining o‘z asari) kitoblar javonga chiqsin.

### Kamera bilan skanerlash va ko‘p fayl yuklash

**Kamera.** Kitob berish va qaytarish oynasida maydon yonida kamera tugmasi bor. Telefon kamerasi QR va shtrix-kodlarni o‘qiydi (o‘quvchi kartasi, kitobdagi raqam). Kitob berishda ketma-ketlik: o‘quvchi → kitob → bitta «Kitobni berish» tugmasi, keyin «Keyingi o‘quvchi». Qaytarishda: kitobni skanerlash → «Qaytarishni tasdiqlash». Kamera bo‘lmasa yoki ruxsat berilmasa, raqamni shu oynaning o‘zida yozish mumkin. Kod o‘qish uchun `vendor/zxing/` (ZXing, Apache-2.0) ishlatiladi, telefonda o‘rnatilgan o‘quvchi bo‘lsa o‘sha.

**Ko‘p fayl.** Kitoblar bo‘limida «Ko‘p fayl qo‘shish»: PDF va audio fayllarni birdan tanlang yoki sudrab tashlang. Fayl nomi bo‘yicha kitob o‘zi topiladi (masalan «O‘tkan kunlar.pdf», «O‘tkan kunlar 01.mp3»), topilmagan yoki noto‘g‘ri topilganini ro‘yxatda tanlab qo‘yasiz. Bir kitobning audio fayllari nom tartibida boblar bo‘ladi.

### Telefon ilovasi (PWA)

Telefonda pastda bo‘limlar paneli chiqadi (Bosh sahifa, Kitoblar, Onlayn, Reyting, Javonim). Til va tungi rejim tepadagi sozlamalar tugmasida turadi. Saytni ilova kabi o‘rnatish mumkin: Android/Chrome’da «Ilovani o‘rnatish» tugmasi, iPhone’da «Ulashish → Bosh ekranga qo‘shish».

Internetsiz: sahifa ochiladi (oxirgi ko‘rilgan kitoblar ro‘yxati bilan), ochilgan PDF kitoblar qurilmada saqlanadi va internetsiz ham ochiladi, audiokitobni pleyerdagi «Internetsiz uchun saqlash» tugmasi bilan yuklab olish mumkin. Kitob fayli almashtirilsa, eski nusxa o‘zi o‘chadi.

Fayllar: `manifest.webmanifest`, `sw.js`, `icons/`. Ularni o‘chirmang.

### Sayt ichida o‘qish

PDF endi yangi oynada emas, saytning o‘zida ochiladi: sahifa eslab qolinadi, xatcho‘p, uch xil sahifa rangi (oq, sepiya, tungi), kattalashtirish va sahifa surgichi bor. Buning uchun `vendor/pdfjs/` papkasida PDF.js (Mozilla, Apache-2.0) turadi; uni o‘chirmang. O‘quvchi ochilmasa, PDF avvalgidek brauzerning o‘zida ochiladi.

### Audiokitoblar

Har bir kitobga bir nechta audio bob biriktirish mumkin; kitobxon **Tinglash** ni bosganda to‘liq ekranli pleyer ochiladi (muqova, 15 soniya orqaga/oldinga, tezlik, uyqu taymeri, boblar ro‘yxati, pastda kichik pleyer, qayerda to‘xtagan joyidan davom etish).

**Qo‘shimcha sozlash shart emas:** PDF uchun ulangan `SUPABASE_URL` va `SUPABASE_SERVICE_KEY` shu yerda ham ishlaydi. Audio uchun alohida yopiq ombor (`audiobooks`) birinchi yuklashda o‘zi yaratiladi.

**Kutubxonachi:** panel → **Kitoblar** → kitob nomini bosing → **Audio boblarni qo‘shish** (bir nechta faylni birdan tanlash mumkin; fayl nomlari bo‘yicha tartiblanadi, davomiyligi o‘zi o‘lchanadi). Boblarni nomlash, ↑/↓ bilan tartiblash, tinglab ko‘rish va ✕ bilan o‘chirish (ikki marta bosiladi) shu yerda.

**Hajm:** Supabase bepul tarifida bitta fayl 50 MB gacha, jami taxminan 1 GB. Shuning uchun uzun kitobni 10–20 daqiqalik boblarga bo‘ling (MP3 64–96 kbit/s bo‘lsa, 50 MB taxminan 70–100 daqiqa).

## Bilib qo‘ying

- **Kim o‘zgartira oladi.** Faqat parolni kiritgan qurilma. Parolni server tekshiradi, sahifa ichida parol ham, uning izi ham yo‘q.
- **Hamma nimani ko‘radi.** Kitoblar, kim nima olgani, band qilgani yoki so‘ragani, sinf topshiriqlari, postlarga bosilgan yurakchalar va o‘sha kishilarning ismi, sinfi hamda house’i. Hali kitob olmaganlar ro‘yxati, kodlar va **Faoliyat jurnali** faqat kutubxonachiga boradi.
- **Yangilanish.** O‘quvchilar sahifasi ochilganda darhol, ochiq turgan bo‘lsa taxminan bir daqiqada yangilanadi.
- **Ikki kutubxonachi bir vaqtda saqlasa**, ikkinchisiga xabar chiqadi va u amalni qaytadan bajaradi. Hech narsa jimgina ustiga yozilmaydi.
- **Internet uzilsa**, panel o‘zgarishni ushlab turadi va qayta urinadi; tepada “Hali saqlanmadi” deb turadi.
- **Zaxira.** **Ma’lumotlar → Zaxira faylini saqlash** hamma narsani faylga yuklab beradi. Server ham har kunning birinchi o‘zgarishidan oldingi holatni 30 kun saqlab turadi (`library` omborida `snap-YYYY-MM-DD`).
- **Noto‘g‘ri parol.** Besh marta xato kiritilgach, o‘sha manzil 30 soniya kutadi.
- Repozitoriy **Private** bo‘lsin: `netlify/functions/library.mjs` ichida o‘quvchilar va ustozlar ro‘yxati, ularning kodlari va kitoblar ro‘yxati bor. `mutolaaxona-kodlar.pdf` ni ham faqat tarqatish uchun ishlating. Saytning o‘zidan bu faylni ochib bo‘lmaydi (`_redirects` yopadi).
