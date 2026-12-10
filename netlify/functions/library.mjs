// The shared library: one JSON document kept in Netlify Blobs, so every device sees the same books and loans.
//
//   GET  /api/library            anyone         the books, the loans and the people who have borrowed (no e-mails, no card codes)
//        …?z=1                                  the same, packed with gzip (the page unpacks it itself); works on every address below
//   GET  /api/library?since=7    anyone         { unchanged: true } while the library is still at revision 7
//   GET  /api/library?full=1     librarian      everything
//   PUT  /api/library            librarian      { rev, data }  saves, unless another device saved first (409)
//   POST /api/library/login      { passcode }   gives the desk a token for 12 hours
//
// Readers book titles for themselves. Each person has a reader number (S-146) and a personal code the librarian hands out:
//   POST /api/library/reader/login   { no, pin }      gives that reader a token for 90 days
//   POST /api/library/reserve        { bookId, days } reader: book a title (set aside at once, or a place in the queue); days: how long they need it
//   POST /api/library/unreserve      { id }           reader: give the booking up
//   POST /api/library/act            { op, … }        reader: ask for more days (renew / unrenew), set a monthly goal (goal), change
//                                                     their own code (pin), change the days of a booking (holddays), like a post of the reading
//                                                     feed (like) or stay out of the feed (feed); a teacher: set reading for classes (assign / unassign)
//   GET  /api/library/audio?id=12&v=x signed-in    a link (valid for hours) to one chapter of the book's audiobook;  POST / DELETE (librarian) add or remove a chapter file
//   GET  /api/library/ebook?id=12    signed-in    a short-lived link to the book's PDF;  POST (librarian) asks for an upload link, DELETE (librarian) removes a file
//   GET  /api/library/cover?id=12    anyone           the cover picture of a book;  PUT (librarian) stores it, an empty PUT removes it
//   PUT  /api/library/avatar         reader           stores a profile picture (a small JPEG) and answers { v }; the reader then makes it
//                                                     theirs with POST /act { op: 'pic', v }.  PUT ?id=12 with an empty body (librarian) deletes
//   GET  /api/library/avatar?id=12&v=…  whoever knows v   the picture; v cannot be guessed and is handed out only by
//   GET  /api/library/pics           reader, librarian   { rev, pics: { id: v } }: which picture each reader has
// A reader's change is one small step applied here, on the server, and written down in a journal. When the desk then
// saves a copy of the library that is a few such steps behind, the steps are applied to it again instead of being lost,
// so a student booking a book never makes the librarian repeat anything.
//
// The passcode is checked here, on the server. Set it in Netlify: Site configuration > Environment variables > DESK_PASSCODE.
// Without that variable the built-in default below is used (change it with: node set-passcode.mjs "new passcode").
import { getStore } from '@netlify/blobs';
import { createHash, createHmac, pbkdf2Sync, randomBytes, timingSafeEqual } from 'node:crypto';
import { gunzipSync, gzipSync } from 'node:zlib';

const DESK_LOCK = { salt: '64de70e82c825a937282cf0dbcb25307', hash: '6c5eaecb26c305948efdec0024dfcefdd71dab5d796258f12094ad2528dbb4e7', iterations: 150000 };
const TOKEN_HOURS = 12;
const MAX_BYTES = 5_000_000;          // a school library with 7 000 copies is about a fifth of this
const FREE_TRIES = 5;                 // wrong passcodes from one address before it has to wait
const WAIT_SECONDS = 30;              // kept short: a whole school often shares one address, the librarian included
const PUBLIC_CACHE_SECONDS = 10;      // how long Netlify's CDN may reuse the public answer
const READER_DAYS = 90;               // how long a reader stays signed in on a device
const ZONE_HOURS = 5;                 // the school's clock: Asia/Samarkand, UTC+5, no daylight saving
const SERVER_VER = 16;                 // raise with every change the page relies on: the desk warns when the page is newer than this file
const JOURNAL = 1000;                 // how many recent steps are remembered for a desk that saves late (likes are steps too)
const COVER_BYTES = 200_000;          // a cover picture is a small JPEG the page has already cut to size
const AVATAR_BYTES = 80_000;          // a profile picture: 320 x 320, cut by the page
const today = () => new Date(Date.now() + ZONE_HOURS * 3600 * 1000).toISOString().slice(0, 10);

const env = (name) => globalThis.Netlify?.env?.get?.(name) ?? process.env[name] ?? '';
const store = () => getStore({ name: 'library', consistency: 'strong' });
const sha = (text) => createHash('sha256').update(text).digest();
/** An answer as JSON. A big one is packed with gzip when the page asked for that (?z=1): a megabyte becomes about a tenth. */
function json(body, status = 200, headers = {}, zip = false) {
  const text = JSON.stringify(body);
  if (zip && text.length > 4000) return new Response(gzipSync(text), { status, headers: { 'content-type': 'application/octet-stream', 'x-library-gzip': '1', 'cache-control': 'no-store', ...headers } });
  return new Response(text, { status, headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', ...headers } });
}

// ---- passcode and tokens
function passcodeOk(given) {
  const set = env('DESK_PASSCODE');
  if (set) return timingSafeEqual(sha(given), sha(set));
  const hash = pbkdf2Sync(given, Buffer.from(DESK_LOCK.salt, 'hex'), DESK_LOCK.iterations, 32, 'sha256');
  return timingSafeEqual(hash, Buffer.from(DESK_LOCK.hash, 'hex'));
}
/** Changing the passcode ends every open desk session, because the passcode is part of what gets signed. */
const passcodeMark = () => sha(env('DESK_PASSCODE') || DESK_LOCK.hash).toString('hex').slice(0, 16);
async function secret(s) {
  let key = await s.get('auth-secret');
  if (!key) { await s.set('auth-secret', randomBytes(32).toString('hex'), { onlyIfNew: true }); key = await s.get('auth-secret'); }
  return key;
}
const sign = (exp, key) => createHmac('sha256', key).update(`desk.${exp}.${passcodeMark()}`).digest('base64url');
async function signedIn(req, s) {
  const m = /^Bearer (\d{10,16})\.([\w-]{20,})$/.exec(req.headers.get('authorization') || '');
  if (!m || Number(m[1]) < Date.now()) return false;
  const want = Buffer.from(sign(m[1], await secret(s))), got = Buffer.from(m[2]);
  return want.length === got.length && timingSafeEqual(want, got);
}

/** Count one try against a limit BEFORE the secret is looked at. The counter is written with compare-and-swap, so a burst of
    parallel guesses is counted one by one and cannot slip past. Returns the seconds to wait, or 0 when this try may go ahead.
    After `free` tries in a row the next ones are let through one per wait; a correct answer or a quiet `window` clears the count. */
async function countTry(s, key, lim, now) {
  for (let i = 0; i < 12; i++) {
    const cur = await s.getWithMetadata(key, { type: 'json' });
    let v = cur && cur.data ? cur.data : null;
    if (!v || now - (v.last || 0) > lim.window) v = { n: 0, until: 0 };
    if (now < v.until) return Math.ceil((v.until - now) / 1000);
    const n = v.n + 1, wait = n >= lim.free ? lim.wait(n) : 0;
    const put = await s.setJSON(key, { n, last: now, until: wait ? now + wait * 1000 : 0 }, cur ? { onlyIfMatch: cur.etag } : { onlyIfNew: true });
    if (!put || put.modified !== false) return 0;
  }
  return 3;   // the counter itself is being hammered: ask again in a moment
}
const DESK_TRIES = { free: FREE_TRIES, wait: () => WAIT_SECONDS, window: 15 * 60 * 1000 };
async function login(req, context, s) {
  const ip = context?.ip || req.headers.get('x-nf-client-connection-ip') || 'unknown';
  const key = `tries-${sha(ip).toString('hex').slice(0, 32)}`, now = Date.now();
  let body = null; try { body = await req.json(); } catch (_) { /* not JSON */ }
  const given = body && typeof body.passcode === 'string' ? body.passcode : '';
  const wait = await countTry(s, key, DESK_TRIES, now);
  if (wait) return json({ error: 'wait', wait }, 429);
  if (!given || given.length > 200 || !passcodeOk(given)) return json({ error: 'wrong' }, 401);
  await s.delete(key);
  const exp = now + TOKEN_HOURS * 3600 * 1000;
  return json({ token: `${exp}.${sign(exp, await secret(s))}`, exp });
}

// ---- readers: a reader number plus the personal code. The code lives in the library (people[].pin), only the desk ever receives it.
const noKey = (v) => String(v || '').toUpperCase().replace(/[\s\-_.№#]/g, '').replace(/С/g, 'S').replace(/Т/g, 'T');   // Cyrillic С and Т count as S and T
const trimZeros = (k) => k.replace(/^([A-Z]*)0+(?=\d)/, '$1');
/** Everyone the typed number can mean: "S-146", "s146", "146" (and "5" can be S-005 or T-05; the code decides). */
function readersFor(d, typed) {
  const k = trimZeros(noKey(typed));
  if (!k || k.length > 12) return [];
  return d.people.filter((p) => { const mine = trimZeros(noKey(p.no)); return !!mine && (mine === k || (/^\d+$/.test(k) && mine.replace(/^[A-Z]+/, '') === k)); });
}
/** Changing a reader's code ends that reader's sessions, because the code is part of what gets signed. */
const readerSign = (p, exp, key) => createHmac('sha256', key).update(`reader.${p.id}.${exp}.${sha(String(p.pin)).toString('hex').slice(0, 16)}`).digest('base64url');
function readerOf(req, d, key) {
  const m = /^Reader (\d{1,9})\.(\d{10,16})\.([\w-]{20,})$/.exec(req.headers.get('authorization') || '');
  if (!m || Number(m[2]) < Date.now()) return null;
  const p = d.people.find((x) => x.id === Number(m[1]));
  if (!p || !p.pin || p.active === false) return null;
  const want = Buffer.from(readerSign(p, m[2], key)), got = Buffer.from(m[3]);
  return want.length === got.length && timingSafeEqual(want, got) ? p : null;
}
/** Tries are counted per person (so one reader's code cannot be guessed: five quick tries, then one every two minutes, then slower
    and slower) and, loosely, per address (so nobody can go through the whole school; loose, because a school shares one address).
    The count belongs to the code as well as the person: a new code from the librarian starts it afresh. */
const LIMITS = {
  who: { free: 5, wait: (n) => (n < 10 ? 120 : n < 20 ? 900 : 3600), window: 24 * 3600 * 1000 },
  ip: { free: 300, wait: () => 30, window: 10 * 60 * 1000 },
};
const whoKey = (p) => `rwho-${p.id}-${sha(String(p.pin)).toString('hex').slice(0, 12)}`;
async function readerLogin(req, context, s) {
  let body = null; try { body = await req.json(); } catch (_) { /* not JSON */ }
  const typed = noKey(body && typeof body.no === 'string' ? body.no : ''), pin = (body && typeof body.pin === 'string' ? body.pin : '').replace(/\D/g, '');
  if (!typed || typed.length > 12 || !pin || pin.length > 12) return json({ error: 'wrong' }, 401);
  const ip = context?.ip || req.headers.get('x-nf-client-connection-ip') || 'unknown', now = Date.now();
  const busy = await countTry(s, `rip-${sha(ip).toString('hex').slice(0, 32)}`, LIMITS.ip, now);
  if (busy) return json({ error: 'wait', wait: busy }, 429);
  const d = withStart(await s.get('doc', { type: 'json' })).data;
  const readers = readersFor(d, typed).filter((p) => p.pin && p.active !== false), given = sha(pin);
  let hit = null, wait = 0, checked = 0;
  if (!readers.length) wait = await countTry(s, `rwho-x-${sha(trimZeros(typed)).toString('hex').slice(0, 32)}`, LIMITS.who, now);   // a number nobody has is counted too
  for (const p of readers) {
    const w = await countTry(s, whoKey(p), LIMITS.who, now);
    if (w) { wait = Math.max(wait, w); continue; }
    checked++;
    if (timingSafeEqual(sha(String(p.pin)), given)) { hit = p; break; }
  }
  if (!hit) return wait && !checked ? json({ error: 'wait', wait }, 429) : json({ error: 'wrong' }, 401);
  await s.delete(whoKey(hit));
  const exp = now + READER_DAYS * 24 * 3600 * 1000;
  return json({ token: `${hit.id}.${exp}.${readerSign(hit, exp, await secret(s))}`, exp, me: { id: hit.id, no: hit.no, kind: hit.kind, enName: hit.enName, uzName: hit.uzName, cls: hit.cls, house: hit.house } });
}

// ---- the school's own list: students by grade and teachers
// It is the library's starting state, so the desk has everyone from the first minute and nothing has to be loaded by hand.
// build-netlify.py copies the list here from the page source. Visitors never receive it: only people who have borrowed
// are sent to readers, and _redirects keeps this file itself from being downloaded.
// The school's books follow, from the library's own list. They are part of the starting state as well, and a library
// that was saved before the books were added gets them on its next read (see mergeCatalog).
/*<roster>*/
const ROSTER = {
  classes: [
    ['5', ["Allaberganova Xusniya", "Amonboyev Fazliddin", "Azimov Ulug‘bek", "Bekpo‘latov A’zamjon", "Durdibayev Temur", "Egamberdiyev Shohjahon", "Jumanazarov Shohjahon", "Karimbayev Asrorbek", "Kutlimuratov Muhammadmurod", "Mametov Bobur", "Matchonova Laziza", "Matkarimov Azizbek", "Maxsudov Shixnazar", "Muxiddinov Bahodirjon", "Otaboyev Aslbek", "Palvannazirov Javohirbek", "Po‘latova Aziza", "Rahmanov Nurmuhammad", "Saparbayeva Umida", "Shamuratov Sadulla", "Soburov Sarvarbek", "Sultonbayev Mehrojbek", "Sultonov Abror", "Xolmurodov Suroj"]],
    ['6', ["Abdullayev Bunyodbek", "Axmedov Rajabboy", "Axmedov Sardorbek", "Baxramov Musobek", "Begnazarov Abdulaziz", "Egamberganov Artur", "Ermatov Kamronbek", "Farxodov Abrorbek", "Ismailov Iskandar", "Janibekov Islombek", "Kamilbayeva Dilnura", "Kurbanbayev Asilbek", "Kurbobayev Masharip", "Nuroddinova Yulduz", "Nurullayev Muhammadali", "Ollaberganov Abduakbar", "Ollaberganova Shahnoza", "Otaxonova Munira", "Rajabboyev Hojiakbar", "Raxmatullayeva Shohina", "Saidnazarova Dilfuza", "Suvanova Hamida", "Tuxtabayev Davud", "Umarjonov Dovud"]],
    ['7', ["Abdullayev Azizbek", "Ataxonov Akbarjon", "Atayeva Barno", "Azimov Boburbek", "Baxtiyarov Abdulaziz", "Baxtiyarov Elyor", "Baxtiyorov Abdulaziz", "Jumaboyev Nurali", "Jumanazarov E’zozbek", "Maqsudbekova Nilufar", "Matyusupov Nurbek", "Navruzov Nursulton", "Otabekov Musobek", "Qo‘chqarov Bilolbek", "Rajabbayev Musobek", "Raximov Rizobek", "Sapayev Mustafo", "Shanazarov Behruzbek", "Shomurotov Mirjalol", "Xamdamov Suhrobbek", "Xursandov Feruzbek", "Yangiboyeva Dilshoda", "Yo‘ldashov Jonibek", "Yusupboyeva Rahimajon"]],
    ['8', ["Abdullayev Jaloliddin", "Alimbayev Salohiddin", "Baxramov Umrbek", "Baxtiyorova Zilola", "Boxodirov Behruzbek", "Ibadullayeva Zuhraxon", "Jumaboyev Baxtiyor", "Komilov Zafar", "Maksudov Diyorbek", "Maxsudov Polvonbek", "Mirzakarimov Nodirbek", "Niyozmetov Azizbek", "Odilbekov Madaminbek", "Otabekova Shaydo", "O‘ktamboyev Mirjahon", "Ravshanov Asilbek", "Rustamov Behruzbek", "Sadikov Hasanboy", "Saparboyev Sardorbek", "Sobirov Sobirjon", "Sultannazarov Akbar", "Urinbayeva Adiba", "Xudayarov Doniyor", "Xusinov Axrorbek"]],
    ['9', ["Atayev Zufar", "Azamatov Alibek", "Bahodirov Behruzbek", "Bakdurdiyev Laziz", "Dushamboev Shahjahon", "Dushamov Ulug‘bek", "Ergashboyev Yunusbek", "Ergashboyeva Rayhonoy", "Erkinov Muhammadamin", "Kuryazov Javoxir", "Masharipov Bekzod", "Masharipova Mushtariy", "Matchanov Javohir", "Polvanazirova Nodiraxon", "Rajabbayev Ibrat", "Rajabboyeva Malika", "Raximov Ne’matjon", "Salayev Rasulbek", "Sardorov Kamronbek", "Shamilov Shohruh", "Sultanbayev Akmal", "Tuxtabayev Deniz", "Ulug‘bekov Mironshox", "Ulug‘bekova Mohira"]],
    ['10', ["Aminboeva Ruxshona", "Bahodirova Mushtariybonu", "Baxtiyarov Oybek", "Bekmuratov Akbar", "Davronbekov Bardiboy", "Gul’matov Behruzbek", "Ikromov Muhammadjon", "Islomboev Bunyobek", "Karimboyev Olloshukur", "Komiljonova Shahrizoda", "Ko‘palov Shohjahon", "Matkarimov Odilbek", "Otaboyev Islombek", "Otaxonov Asadbek", "Rustamov Nurazizbek", "Saitjanov Abbos", "Sa’dullayev Hasanboy", "Sa’dullayev Husanboy", "Shukurlayev Samadjon", "Sobirova Guli", "Sotimbaev Ibratbek", "Taxirjanov Abdulaziz", "Yangiboyeva Shahzoda", "Yo‘ldoshev Abdulloh"]],
    ['11', ["Allaberganov Xudoybergan", "Arslonbekov Dilmurod", "Azadov Sanjarbek", "Baxramov Kamronbek", "Bobojonov O‘tkirbek", "Duschanova Nigina", "Iskandarov Shohruhbek", "Komilov Javohir", "Matmuratov Amirhon", "Nazarov Rasulbek", "Ozimboyev Abror", "Ozodov Munisbek", "O‘rozmatov Mirjalol", "Radjapboyev Murodbek", "Rajabboyev Shahriyor", "Rajabov Sahriyor", "Sadullayev Asadulloh", "Sadullayev Jasurbek", "Shoxnazarova Gulsanam", "Ulug‘bekova Dinora", "Xajiyev Xajiboy", "Xamroyeva Nilufar", "Xojayeva Shaxloxon", "Yangiboeva Farangiz"]],
  ],
  teachers: ["Adolat Alimjanovna", "Adolat Allaberganova", "Atamurad Matnazarov", "Bunyod Khalikberdiev", "Clement Odera", "Dilnoza Atadjanova", "Donovan Solomons", "Farhod Allaberganov", "Farook Ali", "Farrux Xakimov", "Gavin Haschek", "Hamza Otayev", "Iqbola Ortiqova", "Ivy Mogano", "Ixtiyor Xudarganov", "Jacinta Muriu", "Kakai Wasula", "Laila Botirova", "Lobar Ismayilova", "Madina Masharipova", "Marxabo Davlatova", "Maryanne Deguzman", "Muyassar Maxsudovna", "Muyassar Palvanova", "Nargiza Khamraeva", "Nilufar Babajanova", "Nodirbek Xusinov", "Otabek Ganjayev", "Oybek Abdullayev", "Paul Wangui", "Ramazon Ruzimov", "Rashid Rajapov", "Reyno Abasolo", "Sarvar Sharipov", "Sattorbek Yo‘ldoshev", "Sevara Norbaeva", "Shahlo Ibragimova", "Shirin Bayjanova", "Shohruh Madrimov", "Shohsura Shavkatova", "Shoira Gulamova", "Shujaat Khan", "Silondiwe Mathebula", "Soxiba Babanazarova", "Stephan Safari", "Vaisbek Atanazarov", "Yullrich Cloete", "Zafar Ismoilov", "Zilola Raximberganova"],
  // Houses 2026-2027, from the school's own list: every student of a house, its captain included.
  houses: [
    ["Abdurauf Fitrat", ["Abdullayev Bunyodbek", "Allaberganova Xusniya", "Aminboeva Ruxshona", "Ataxonov Akbarjon", "Baxramov Kamronbek", "Baxramov Umrbek", "Baxtiyarov Elyor", "Baxtiyorova Zilola", "Boxodirov Behruzbek", "Durdibayev Temur", "Egamberganov Artur", "Jumanazarov E’zozbek", "Karimbayev Asrorbek", "Karimboyev Olloshukur", "Kurbobayev Masharip", "Kutlimuratov Muhammadmurod", "Masharipov Bekzod", "Matmuratov Amirhon", "Odilbekov Madaminbek", "Ollaberganov Abduakbar", "Ollaberganova Shahnoza", "Otaboyev Aslbek", "Otaxonov Asadbek", "Ozodov Munisbek", "Polvanazirova Nodiraxon", "Rajabbayev Ibrat", "Rajabbayev Musobek", "Rustamov Nurazizbek", "Sadullayev Asadulloh", "Saparboyev Sardorbek", "Shamilov Shohruh", "Shamuratov Sadulla", "Shomurotov Mirjalol", "Sultanbayev Akmal", "Sultannazarov Akbar", "Taxirjanov Abdulaziz", "Tuxtabayev Davud", "Tuxtabayev Deniz", "Xajiyev Xajiboy", "Xamroyeva Nilufar", "Yo‘ldoshev Abdulloh", "Yusupboyeva Rahimajon"]],
    ["Abdulla Qodiriy", ["Alimbayev Salohiddin", "Amonboyev Fazliddin", "Atayeva Barno", "Axmedov Rajabboy", "Davronbekov Bardiboy", "Dushamov Ulug‘bek", "Ergashboyev Yunusbek", "Ergashboyeva Rayhonoy", "Ermatov Kamronbek", "Farxodov Abrorbek", "Ibadullayeva Zuhraxon", "Iskandarov Shohruhbek", "Matkarimov Odilbek", "Maxsudov Polvonbek", "Maxsudov Shixnazar", "Mirzakarimov Nodirbek", "Nuroddinova Yulduz", "Nurullayev Muhammadali", "Otaxonova Munira", "Ozimboyev Abror", "O‘rozmatov Mirjalol", "Palvannazirov Javohirbek", "Qo‘chqarov Bilolbek", "Radjapboyev Murodbek", "Rahmanov Nurmuhammad", "Rajabboyeva Malika", "Ravshanov Asilbek", "Raximov Ne’matjon", "Raximov Rizobek", "Sadikov Hasanboy", "Salayev Rasulbek", "Saparbayeva Umida", "Sapayev Mustafo", "Sa’dullayev Hasanboy", "Shoxnazarova Gulsanam", "Shukurlayev Samadjon", "Sobirova Guli", "Sotimbaev Ibratbek", "Sultonov Abror", "Ulug‘bekova Dinora", "Xursandov Feruzbek", "Yo‘ldashov Jonibek"]],
    ["Mahmudxo‘ja Behbudiy", ["Abdullayev Azizbek", "Allaberganov Xudoybergan", "Axmedov Sardorbek", "Azadov Sanjarbek", "Azamatov Alibek", "Azimov Ulug‘bek", "Bahodirov Behruzbek", "Bahodirova Mushtariybonu", "Bakdurdiyev Laziz", "Baxtiyarov Abdulaziz", "Baxtiyarov Oybek", "Baxtiyorov Abdulaziz", "Begnazarov Abdulaziz", "Bekpo‘latov A’zamjon", "Duschanova Nigina", "Dushamboev Shahjahon", "Ikromov Muhammadjon", "Jumaboyev Baxtiyor", "Jumaboyev Nurali", "Kamilbayeva Dilnura", "Komilov Javohir", "Komilov Zafar", "Ko‘palov Shohjahon", "Kurbanbayev Asilbek", "Maksudov Diyorbek", "Masharipova Mushtariy", "Matchonova Laziza", "Matkarimov Azizbek", "Muxiddinov Bahodirjon", "Niyozmetov Azizbek", "Otabekova Shaydo", "Otaboyev Islombek", "Rajabboyev Hojiakbar", "Rustamov Behruzbek", "Saitjanov Abbos", "Sardorov Kamronbek", "Sultonbayev Mehrojbek", "Suvanova Hamida", "Xamdamov Suhrobbek", "Xojayeva Shaxloxon", "Yangiboyeva Dilshoda"]],
    ["Cho‘lpon", ["Abdullayev Jaloliddin", "Atayev Zufar", "Azimov Boburbek", "Baxramov Musobek", "Bekmuratov Akbar", "Bobojonov O‘tkirbek", "Egamberdiyev Shohjahon", "Erkinov Muhammadamin", "Gul’matov Behruzbek", "Islomboev Bunyobek", "Ismailov Iskandar", "Janibekov Islombek", "Jumanazarov Shohjahon", "Komiljonova Shahrizoda", "Kuryazov Javoxir", "Mametov Bobur", "Maqsudbekova Nilufar", "Matchanov Javohir", "Matyusupov Nurbek", "Navruzov Nursulton", "Nazarov Rasulbek", "Otabekov Musobek", "O‘ktamboyev Mirjahon", "Po‘latova Aziza", "Rajabboyev Shahriyor", "Rajabov Sahriyor", "Raxmatullayeva Shohina", "Sadullayev Jasurbek", "Saidnazarova Dilfuza", "Sa’dullayev Husanboy", "Shanazarov Behruzbek", "Sobirov Sobirjon", "Soburov Sarvarbek", "Ulug‘bekov Mironshox", "Ulug‘bekova Mohira", "Umarjonov Dovud", "Urinbayeva Adiba", "Xolmurodov Suroj", "Xudayarov Doniyor", "Xusinov Axrorbek", "Yangiboeva Farangiz", "Yangiboyeva Shahzoda"]],
  ],
};
/*</roster>*/
/*<catalog>*/
// [title, [[row, copies, (label when the row's differs)], …], site genre, label of the list's "Nashrlar nomi" column]
const CATALOG = [
  ["Рус адабиёти дурдоналари \"Пушкин\", 91-жилд (лотин)", [[1, 1]], "world", "badiiy-k"],
  ["М.Н. Аникина. А дан Я гача Рус тилини поғонама поғона урганамиз", [[2, 5]], "lang", "badiiy-k"],
  ["Зарифа Ускинова. Замонавий рус тили граматикаси", [[3, 5]], "lang", "til"],
  ["Жорж Оруэлл:1984", [[4, 5]], "world", "badiiy-k"],
  ["Чампо отли илон", [[5, 5]], "kids", "badiiy-k"],
  ["Уч сайёхнинг сафари", [[6, 5]], "world", "badiiy-k"],
  ["Уткир зехинлилар", [[7, 7]], "science", "badiiy-k"],
  ["И дольше века длится день", [[8, 2]], "world", "badiiy-k"],
  ["Шаркона тарбия 3", [[9, 1], [73, 1, "oquv"]], "science", "badiiy-k"],
  ["Юлдузлар мангу ёнади", [[10, 2]], "uzlit", "badiiy-k"],
  ["Cambridge IGCSE level Computer Science Second Edition Algoritms, Programming and Logic(2years) 9781398318472", [[11, 50]], "cambridge", "cambridge"],
  ["Девоний Ниёзий", [[12, 2]], "uzlit", "badiiy-k"],
  ["Киме оламига саёхат", [[13, 2]], "science", "badiiy-k"],
  ["9781107665996Camdridge chekpoint Mathematics Practice book 8", [[14, 23]], "cambridge", "cambridge"],
  ["Узбек халк эртаклари Акл ва бойлик", [[15, 3]], "kids", "badiiy-k"],
  ["Алгебрадан масаллар туплами", [[16, 9]], "school", "badiiy-k"],
  ["Ун беш ёшли капитан", [[17, 4]], "world", "badiiy-k"],
  ["Кашкир улиган тун", [[18, 4]], "uzlit", "badiiy-k"],
  ["Сунги ижро", [[19, 7]], "uzlit", "badiiy-k"],
  ["Oxford Bookworms Library Stage 4 Bestseller Pack (10)=30", [[20, 3]], "english", "oxford"],
  ["\"Товуш сояси\" 53 жилд", [[21, 1]], "world", "badiiy-k"],
  ["Cambridge International AS &", [[22, 28]], "cambridge", "cambridge"],
  ["Шавкат Мирзиёев \"Танқидий тахлил, қатий тартиб интизом ва шахсий жавобгарлик - ҳар бир раҳбар фаолиятининг кундалик қоидаси бўлиши керак\"", [[23, 3]], "society", "siyosiy"],
  ["Ижод боғидан гулдаста", [[24, 12]], "uzlit", "badiiy-k"],
  ["Математикадан қизиқарли масалалар", [[25, 5]], "science", "oquv"],
  ["Чингиз Айтматов Қасандра Тамғаси", [[26, 5]], "world", "badiiy-k"],
  ["Кулга тушмас касоскор", [[27, 5]], "world", "badiiy-k"],
  ["Суз чамани", [[28, 9]], "uzlit", "badiiy-k"],
  ["Жалолиддин Румий", [[29, 1]], "world", "badiiy-k"],
  ["Вафо маликаси ёхуд Амир темур ва Улжай ока кисмати", [[30, 2]], "uzlit", "badiiy-k"],
  ["Топишмоклар М.Ахмедов", [[31, 8]], "kids", "badiiy-k"],
  ["Янги таҳрирдаги Ўзбекистон Республикасининг Конституциясининг матни А4 форматдаги кирил тилида", [[32, 4]], "society", "siyosiy"],
  ["Янги Ўзбекистон тараққиёт стратегияси (кирил)", [[33, 1]], "society", "siyosiy"],
  ["Complete Chemistry for Cambridge IGCSE® & O Level", [[34, 56]], "cambridge", "cambridge"],
  ["Адолат манзили", [[35, 5]], "uzlit", "badiiy-k"],
  ["Бемор А.Каххор", [[36, 5]], "uzlit", "badiiy-k"],
  ["Бола подшодир", [[37, 5], [114, 5]], "science", "badiiy-k"],
  ["Фарзандар китобди", [[38, 5]], "science", "badiiy-k"],
  ["Ака ука", [[39, 4]], "uzlit", "badiiy-k"],
  ["Окчорлок", [[40, 5]], "kids", "badiiy-k"],
  ["Тулкичанинг саргузаштлари", [[41, 4]], "kids", "badiiy-k"],
  ["Пиноккионииг саргузаштлари", [[42, 2]], "kids", "badiiy-k"],
  ["Рус адабиёти дурдоналари \"Тирилиш\",18- жилд(узб/лотин),", [[43, 2]], "world", "badiiy-k"],
  ["Ўткир Ҳошимов \"Икки эшик орасида\"", [[44, 5]], "uzlit", "badiiy-k"],
  ["\"Odob axloq kitobi\" Beruniy", [[45, 10]], "science", "badiiy-l"],
  ["\"Aljabrning tug‘ilishi\" M.Osim", [[46, 5]], "science", "badiiy-l"],
  ["Қушлар дунёсига саёхат", [[47, 1]], "science", "badiiy-k"],
  ["Севги шундай навбахорки Э.Вохидов", [[48, 1]], "uzlit", "badiiy-k"],
  ["Озор халк эртаклари", [[49, 6]], "kids", "badiiy-k"],
  ["Учар гилам каттик", [[50, 2]], "kids", "badiiy-k"],
  ["Олтин сочли йигит", [[51, 1], [242, 1]], "kids", "badiiy-k"],
  ["Урушнинг сунги курбони", [[52, 5]], "uzlit", "badiiy-k"],
  ["Шумтакалар", [[53, 7]], "kids", "badiiy-k"],
  ["Кеча ва кундуз", [[54, 5], [191, 5]], "uzlit", "badiiy-k"],
  ["Осий банда О.Ёкубов", [[55, 1], [906, 2]], "uzlit", "badiiy-k"],
  ["ШОХ", [[56, 1]], "uzlit", "badiiy-k"],
  ["Миллий тараккиёт йулимизни катъият билан давом эттириб,", [[57, 2]], "society", "siyosiy"],
  ["Сказки старого дуба,Сказки и рассказы о животных", [[58, 1]], "kids", "badiiy-k"],
  ["Инглизча ашулалар,шеърлар, маколлар, тез айтишлар", [[59, 2]], "lang", "oquv"],
  ["И.С.Тургенев \"Отцы и дети\" (переиздание)", [[60, 2]], "world", "badiiy-k"],
  ["Окшом эртаклари16", [[61, 10]], "kids", "badiiy-k"],
  ["Сехрли бог", [[62, 5]], "kids", "badiiy-k"],
  ["Ун икки йуловчи", [[63, 5]], "world", "badiiy-k"],
  ["Авлиё Сергей", [[64, 15], [569, 1]], "world", "badiiy-k"],
  ["Аловиддининг сехрли чироги", [[65, 6]], "kids", "badiiy-k"],
  ["Олтин тарвуз", [[66, 4]], "kids", "badiiy-k"],
  ["Хрестоматия литературных произведения 1", [[67, 3]], "school", "oquv"],
  ["Cambridge Checkpoint Science Teacher’s Resource 9", [[68, 4]], "cambridge", "cambridge"],
  ["Спортда илмий тадқиқотлар", [[69, 3]], "arts", "oquv"],
  ["\"Тинч Дон\"(4 китобли роман.3-китоб) 44-жилд( лотин)", [[70, 1]], "world", "badiiy-k"],
  ["Бемор", [[71, 10]], "uzlit", "badiiy-k"],
  ["Маугли", [[72, 9]], "kids", "badiiy-k"],
  ["\"Tilla uzuk \"O.Yoqubov", [[74, 5]], "uzlit", "badiiy-l"],
  ["Амур Темур даврдошлари", [[75, 2]], "history", "siyosiy"],
  ["Касос алангасида", [[76, 1]], "uzlit", "badiiy-k"],
  ["Гулливернинг саёхатлари", [[77, 10]], "world", "badiiy-k"],
  ["Cambridge Checkpoint Mathematics Challenge Workbook 9", [[78, 28]], "cambridge", "cambridge"],
  ["Mechanics for Cambridge International AS & A Level: Print & Online Student Book Pack", [[79, 28]], "cambridge", "cambridge"],
  ["Ingliz grammatikasi", [[80, 5]], "lang", "oquv"],
  ["Усмон Гозихон 1-2 китоб", [[81, 7]], "history", "badiiy-k"],
  ["Рустамхон", [[82, 4]], "uzlit", "badiiy-k"],
  ["Роберт Кийосаки", [[83, 6]], "science", "badiiy-k"],
  ["Ернештейин ва иблисвачча", [[84, 7]], "world", "badiiy-k"],
  ["Маленькие дикари", [[85, 1]], "world", "badiiy-k"],
  ["Роял казиноси", [[86, 2]], "world", "badiiy-k"],
  ["Кадимги Рим ва Атилла", [[87, 2], [198, 1]], "history", "badiiy-k"],
  ["Геометриядан масалалар туплами", [[88, 8]], "school", "badiiy-k"],
  ["Изтироб", [[89, 4]], "uzlit", "badiiy-k"],
  ["Папугай золотом кувшине", [[90, 1]], "kids", "badiiy-k"],
  ["Жахон халк эртаклари каттик 1", [[91, 2]], "kids", "badiiy-k"],
  ["Мехробдан чаён", [[92, 5], [699, 2]], "uzlit", "badiiy-k"],
  ["Эй чехраси тобоним Мукумий, Фуркат", [[93, 1]], "uzlit", "badiiy-k"],
  ["Глобаллашув: миллатни асраш маъсулияти", [[94, 1]], "society", "siyosiy"],
  ["Узбек география фани фидоийлари", [[95, 2]], "history", "oquv"],
  ["Инглизча-узбекча-русча лугат (кайта нашр)", [[96, 2]], "lang", "oquv"],
  ["Узбек халк эртаклари Мукбил тош отар", [[97, 3]], "kids", "badiiy-k"],
  ["8-sinf Kimyo", [[98, 9]], "school", "mahalliy"],
  ["Cambridge Checkpoint Mathematics Practice book 7", [[99, 28]], "cambridge", "cambridge"],
  ["Cambridge IGCSE Biology Workbook", [[100, 28]], "cambridge", "cambridge"],
  ["Cambridge International AS & A Level Global Perspectives & Research Digital Teacher’s Resource", [[101, 4]], "cambridge", "cambridge"],
  ["Бокс", [[102, 3]], "arts", "oquv"],
  ["Золотая поэзия Серебряного века", [[103, 2]], "world", "badiiy-k"],
  ["Андиша ва гурур", [[104, 1]], "world", "badiiy-k"],
  ["Курд халк эртаклари", [[105, 5]], "kids", "badiiy-k"],
  ["Шарк хикоя ва ривоятлари", [[106, 1]], "world", "badiiy-k"],
  ["Шеърлар болалар учун Зарчечак", [[107, 1]], "kids", "badiiy-k"],
  ["Mir Alisher Navoiy", [[108, 2]], "uzlit", "badiiy-l"],
  ["Набор кодексов (Бюджет кодекси)", [[109, 1]], "society", "siyosiy"],
  ["9781108948937 Cambridge IGCSE™ Chemistry Digital Teacher’s Resource Access Card", [[110, 2]], "cambridge", "cambridge"],
  ["Cambridge Checkpoint Mathematics Challenge Workbook 8", [[111, 24]], "cambridge", "cambridge"],
  ["Бедор тун томчилари", [[112, 5]], "uzlit", "badiiy-k"],
  ["Ёш билимлилар энциклопедияси", [[113, 20]], "lang", "badiiy-k"],
  ["18 га кирмаган ким бор", [[115, 1]], "uzlit", "badiiy-k"],
  ["Эртаклар яхшиликка етаклар Сусамбил", [[116, 1]], "kids", "badiiy-k"],
  ["Эрону Турон назмул-жавохири", [[117, 2]], "world", "badiiy-k"],
  ["9781107697874 Cambridge Checkpoint Mathematics Coursebook 8", [[118, 28]], "cambridge", "cambridge"],
  ["\"Ko‘xna dunyo\" O.Yoqubov", [[119, 5]], "uzlit", "badiiy-l"],
  ["\"Charli va shakaod fabrikasi\"R.Dal,E.Xogard", [[120, 10]], "world", "badiiy-l"],
  ["Аждодларимиз фожияси", [[121, 2]], "history", "badiiy-k"],
  ["Вой онажон Т.Малик", [[122, 2]], "uzlit", "badiiy-k"],
  ["Сказки под подушки 2", [[123, 1]], "kids", "badiiy-k"],
  ["Уруш ва тинчлик", [[124, 3]], "world", "badiiy-k"],
  ["Ватан мехри", [[125, 1]], "uzlit", "badiiy-k"],
  ["Cambridge IGCSE™ Combined and Co-ordinated Sciences Digital Teacher’s Resource Код IBSN 9781009311373", [[126, 2]], "cambridge", "cambridge"],
  ["Жахон тарихи энг янги давр 1918-1945 йил, 3 кием", [[127, 2]], "school", "badiiy-k"],
  ["ХИМИЯ для поступающих в вузов (янги натр)", [[128, 2]], "school", "oquv"],
  ["\"Чол,киз ва офтаб\" 86 жилд", [[129, 1]], "world", "badiiy-k"],
  ["Шайтанат 4,5", [[130, 1]], "uzlit", "badiiy-k"],
  ["Cambridge AS and A level Chemistry Practical Teacher’s Guide", [[131, 28]], "cambridge", "cambridge"],
  ["Михаил Булгаков Уста ва Маргарита", [[132, 5]], "world", "badiiy-k"],
  ["Луғат инглизча-ўзбекча, ўзбекчағ-инглизча Замиржон Бутаев", [[133, 3]], "lang", "oquv"],
  ["Пауло Коэлё: Алиф", [[134, 5]], "world", "badiiy-k"],
  ["Внеклассное чтение 3", [[135, 5]], "school", "oquv"],
  ["Шаркона тарбия 1", [[136, 1], [200, 1]], "science", "oquv"],
  ["Послание Президента Республики Узбекистан Мирзиёева Олий Мажлису (рус)", [[137, 4]], "society", "siyosiy"],
  ["Шум боланинг набиралари", [[138, 6], [501, 10]], "uzlit", "badiiy-k"],
  ["9781108796750 Cambridge International AS & A Level Physics Digital Teacher’s Resource Access Card", [[139, 2]], "cambridge", "cambridge"],
  ["Шайтонваччанинг найранглари 1", [[140, 2]], "kids", "badiiy-k"],
  ["Болалар учуй шеърлар Зарчечак", [[141, 3]], "kids", "badiiy-k"],
  ["Хикматлар шодаси", [[142, 1]], "uzlit", "badiiy-k"],
  ["Кора либосли келинчак", [[143, 1]], "uzlit", "badiiy-k"],
  ["Сарвкомат Дилбарим", [[144, 2]], "uzlit", "badiiy-k"],
  ["Турсуной Содикова 4", [[145, 2]], "uzlit", "badiiy-k"],
  ["Турсуной Содикова 3", [[146, 2]], "uzlit", "badiiy-k"],
  ["Cambridge IGCSE™ Physics Digital Teacher’s Resource Access Card", [[147, 2], [1539, 1]], "cambridge", "cambridge"],
  ["Уч юз олтмиш турт кун", [[148, 6]], "uzlit", "badiiy-k"],
  ["Пахлавон тошлар", [[149, 4]], "kids", "badiiy-k"],
  ["Дюмчахон", [[150, 5], [355, 6]], "kids", "badiiy-k"],
  ["Қалдирғоч", [[151, 3]], "kids", "badiiy-k"],
  ["Безовталикдан кандай кутулиб яшаш мумкин", [[152, 1]], "science", "badiiy-k"],
  ["Синфдан ташқари ўқиш китоби 4", [[153, 1]], "school", "oquv"],
  ["Cambridge Checkpoint Science Coursebook 9", [[154, 28]], "cambridge", "cambridge"],
  ["Cambridge IGCSE Physics practical Workbook", [[155, 48]], "cambridge", "cambridge"],
  ["\"Тинч Дон\"( торт китобли роман.1-китоб)42-жилд(лотин)", [[156, 1]], "world", "badiiy-k"],
  ["\"Тулқин ва тош\"58-жилд(узбек/лотин)", [[157, 1]], "world", "badiiy-k"],
  ["\"Oxirat\"T.Malik", [[158, 5]], "uzlit", "badiiy-l"],
  ["\"Asrni qaritgan kun\" Ch.Aytmatov", [[159, 5]], "world", "badiiy-l"],
  ["\"Oltin vodiydan shabadalar\"Oybek", [[160, 5]], "uzlit", "badiiy-l"],
  ["\"Уруш ва тинчлик\"3-4 китоб 15-жилд", [[161, 1]], "world", "badiiy-k"],
  ["Рус адабиёти дурдоналари \"Анна Каренина\",(1-китоб),16- жилд(узб/лотин).", [[162, 2]], "world", "badiiy-k"],
  ["Гарри Поттер ва афсонавий тош", [[163, 2]], "world", "badiiy-k"],
  ["Астрономия ва коинот энсиқлопедия", [[164, 5]], "science", "badiiy-k"],
  ["Сунбил билан Гул", [[165, 1], [647, 1]], "kids", "badiiy-k"],
  ["Жаннати одамлар", [[166, 2]], "uzlit", "badiiy-k"],
  ["Суфи Оллохёр", [[167, 2]], "religion", "badiiy-k"],
  ["Рохибнинг кайгуси", [[168, 6]], "world", "badiiy-k"],
  ["Аёзи чузилган бахор", [[169, 3]], "uzlit", "badiiy-k"],
  ["Харитага тушмаган жой", [[170, 5], [253, 5]], "uzlit", "badiiy-k"],
  ["Новые приключения Мюнхаузена и Ходжи Насреддина", [[171, 2]], "kids", "badiiy-k"],
  ["Туккиз хокон салтанати", [[172, 1]], "history", "badiiy-k"],
  ["Том Соернинг бошидан кечирганлари", [[173, 2]], "world", "badiiy-k"],
  ["Амур Темур гарбиё европа адиблари нигохида", [[174, 2]], "history", "siyosiy"],
  ["Хикоялар ва ибратли сузлар", [[175, 3]], "uzlit", "badiiy-k"],
  ["Мехригиёх (узбек халк эртаклари) Эргаш Очилов", [[176, 1]], "kids", "badiiy-k"],
  ["Лайлакларим менинг", [[177, 5]], "uzlit", "badiiy-k"],
  ["Бой ота камбагал ота", [[178, 3]], "science", "badiiy-k"],
  ["Суикасд", [[179, 3], [307, 3]], "world", "badiiy-k"],
  ["Хаётнинг беш тортиги", [[180, 5]], "science", "badiiy-k"],
  ["111 ватандош ьалломаларимиз", [[181, 2]], "history", "siyosiy"],
  ["Фаришта ва ялмоги", [[182, 8]], "kids", "badiiy-k"],
  ["Топишмоклар загадки", [[183, 5]], "kids", "oquv"],
  ["Cambridge Lower Secondary Global Perspectives Stage 8 Teacher’s Book", [[184, 4]], "cambridge", "cambridge"],
  ["\"Болалаик\"33-жилд( лотин)", [[185, 1]], "world", "badiiy-k"],
  ["\"Руйхатларда йуқ эди номи/Тонглар сокин эди бу ерда\"39-жилд(лотин)", [[186, 1]], "world", "badiiy-k"],
  ["Сайланма М.Юсуф", [[187, 1], [332, 2]], "uzlit", "badiiy-k"],
  ["А.Навоий асарларида фалаккиёт сирлари", [[188, 1]], "uzlit", "badiiy-k"],
  ["O‘zbeklar.O`.Hoshimov", [[189, 5]], "uzlit", "badiiy-l"],
  ["Савдогар ва карокчилар", [[190, 3]], "kids", "badiiy-k"],
  ["Руский язик А-Я", [[192, 4]], "lang", "oquv"],
  ["Тирик колиш буюрилган", [[193, 4]], "uzlit", "badiiy-k"],
  ["Уруш аёллар иши эмас", [[194, 10]], "world", "badiiy-k"],
  ["Узбек халк; эртаклари Мукбил тош отар", [[195, 3]], "kids", "badiiy-k"],
  ["Узбек халқ эртаклари Эгри билан Тўғри", [[196, 3]], "kids", "badiiy-k"],
  ["Олимжоннинг саргузаштлари", [[197, 5], [350, 3]], "kids", "badiiy-k"],
  ["Сиз нотик булмокчимисиз?", [[199, 2]], "science", "badiiy-k"],
  ["Уммон остидаги жавохир", [[201, 4]], "world", "badiiy-k"],
  ["Чамадон", [[202, 7]], "world", "badiiy-k"],
  ["Лаънати махлук", [[203, 2]], "world", "badiiy-k"],
  ["Кучадан келган бола", [[204, 2]], "world", "badiiy-k"],
  ["Бог куча болалари", [[205, 4]], "uzlit", "badiiy-k"],
  ["Сказки дядюшки Римуса", [[206, 1]], "kids", "badiiy-k"],
  ["Ака -ука грим эртаклари Миттивойлар совгаси", [[207, 1]], "kids", "badiiy-k"],
  ["Узбек халк эртаклари Нон ва тилла", [[208, 3], [817, 3, "oquv"]], "kids", "badiiy-k"],
  ["International AS & A Level Computer Science Revision Guide", [[209, 28]], "cambridge", "fan"],
  ["Cambridge IGCSE Physics Coursebook", [[210, 28]], "cambridge", "cambridge"],
  ["Саид Ахмад \"Жимжитлик\"", [[211, 5]], "uzlit", "badiiy-k"],
  ["\"Devoni lug‘otit turk\"M.Qoshg‘ariy", [[212, 5]], "lang", "badiiy-l"],
  ["Кайдасан болалигим", [[213, 8]], "uzlit", "badiiy-k"],
  ["Вақт бу пул", [[214, 1]], "science", "badiiy-k"],
  ["Летучий корабль", [[215, 1]], "kids", "badiiy-k"],
  ["Синфдан ташкари укишЗ", [[216, 2]], "school", "oquv"],
  ["Болага китоб беринг", [[217, 4]], "science", "badiiy-k"],
  ["Танхо кайик", [[218, 3]], "world", "badiiy-k"],
  ["Бадият бош мезон", [[219, 4]], "uzlit", "badiiy-k"],
  ["Юракнинг бир чети", [[220, 5]], "uzlit", "badiiy-k"],
  ["Бировга кулма зинхор", [[221, 4]], "kids", "badiiy-k"],
  ["Махтумкули (тарих ва шахе) (Узбекский)", [[223, 2]], "history", "badiiy-k"],
  ["Кичкина Янко", [[224, 2], [674, 1]], "world", "badiiy-k"],
  ["Янги Ўзбекистон тараққиёт стратегияси асосида демократик ислоҳотлар йўлини қатъий давом эттирамиз (лотин)", [[225, 1]], "society", "siyosiy"],
  ["Кухна дунё", [[226, 4], [912, 1]], "uzlit", "badiiy-k"],
  ["Буюк келажагимизни мард ва олийжаноб халкимиз билан бирга курамиз", [[227, 2]], "society", "siyosiy"],
  ["Мари -Анри Бейл Стендал \"Қизил ва қора\"", [[228, 3]], "world", "badiiy-k"],
  ["Cambridge International AS and A Chemistry practical Workbook", [[229, 4]], "cambridge", "cambridge"],
  ["Луғат инглизча-ўзбекча, ўзбекчағ-инглизча 70.000", [[230, 5]], "lang", "til"],
  ["Куринмас одам", [[231, 2], [619, 8]], "world", "badiiy-k"],
  ["Хоразмнинг сунги маликаси", [[232, 2]], "uzlit", "badiiy-k"],
  ["Инглиз тили феъл замонлари (машк ва тест жавоблари) (К.Иногамова)", [[233, 4]], "lang", "til"],
  ["Хотиралар тулкини Г.Хожиев", [[234, 2]], "uzlit", "badiiy-k"],
  ["Масаллар", [[235, 2]], "kids", "badiiy-k"],
  ["Cambridge Lower Secondary Computing Student’s Book 9 Код ISBN: 9781398369825", [[236, 14]], "cambridge", "cambridge"],
  ["Cambridge IGCSE and O Level Business Studies Авторы: Karen Borrington, Peter Stimpson (29 Mar 2018) Код ISBN: 9781510421233", [[237, 24]], "cambridge", "cambridge"],
  ["Янги Ўзбекистонда эркин ва фаровон яшайлик (кирил)", [[238, 1]], "society", "badiiy-k"],
  ["\"Жаноб Головлёвлар\"28-жилд(лотин)", [[239, 1]], "world", "badiiy-k"],
  ["Уйга кайтиш", [[240, 7]], "uzlit", "badiiy-k"],
  ["Севги киссалари", [[241, 8]], "uzlit", "badiiy-k"],
  ["Шайтонваччанинг найранглари 2", [[243, 2]], "kids", "badiiy-k"],
  ["100 билан юзлашиб юринг", [[244, 2]], "science", "badiiy-k"],
  ["Чархпалак Тохир Малик", [[245, 2]], "uzlit", "badiiy-k"],
  ["Cambridge Checkpoint Mathematics Coursebook 7", [[246, 28]], "cambridge", "cambridge"],
  ["Сунги сабок", [[247, 7]], "world", "badiiy-k"],
  ["Пеналопанинг кундалиги", [[248, 7]], "world", "badiiy-k"],
  ["100 Мумтоз файласуф", [[249, 1]], "science", "badiiy-k"],
  ["Бобур. Юлдузли тунлар", [[250, 1]], "uzlit", "badiiy-k"],
  ["STARTING Engilish, 2-синф (укитувчилар учун укув кулланма), 1-китоб (К.Инагамова)", [[251, 2]], "school", "oquv"],
  ["Математика С.Бурхонов", [[252, 3]], "school", "oquv"],
  ["Cambridge Lower Secondary Computing Student’s 7 Код ISBN: 9781398369320", [[254, 14]], "cambridge", "cambridge"],
  ["7-sinf adabiyot", [[255, 6]], "school", "mahalliy"],
  ["Харкимки вафо килса", [[256, 5]], "uzlit", "badiiy-k"],
  ["Шаркнинг энг буюк хукмдори", [[257, 2], [830, 7]], "history", "badiiy-k"],
  ["8-sinf geometriya", [[258, 5]], "school", "mahalliy"],
  ["Complete Physics for Cambridge – third edition IGCSE workbook", [[259, 1]], "cambridge", "cambridge"],
  ["Cambridge International AS and A Level Chemistry Revision Guide", [[260, 28]], "cambridge", "cambridge"],
  ["Кашфиёт ва ихтиролар энсиқлопедия", [[261, 5]], "lang", "badiiy-k"],
  ["\"Gulliverning sayohatlari\"J.Svift", [[262, 10]], "world", "badiiy-l"],
  ["So‘z chamani.Zulfiya", [[263, 5]], "uzlit", "badiiy-l"],
  ["Шухрат васвасаси", [[264, 1]], "world", "badiiy-k"],
  ["Узбек тили имло луғати", [[265, 5]], "lang", "oquv"],
  ["Педагогика энциклопедияси III", [[266, 2]], "lang", "oquv"],
  ["Момо ер кушиги", [[267, 4]], "uzlit", "badiiy-k"],
  ["Самалётдаги угрилик", [[268, 7]], "kids", "badiiy-k"],
  ["Нидо", [[269, 5], [492, 4]], "uzlit", "badiiy-k"],
  ["Сказки и рассказы о животных (переиздание)", [[270, 2]], "kids", "badiiy-k"],
  ["Гарри Поттер ва зоти паст шахзода 6", [[271, 2]], "world", "badiiy-k"],
  ["\"Urush va Tinchlik \" 1-2 kitob", [[272, 5]], "world", "badiiy-l"],
  ["Сунги нидо (узб/кирил)", [[273, 2]], "uzlit", "badiiy-k"],
  ["Суз саньати сузлиги Е.Исоков", [[274, 2]], "lang", "badiiy-k"],
  ["Туркман халк донишмандлиги (янги нашр)", [[275, 1]], "world", "badiiy-k"],
  ["Бировнинг хакки", [[276, 2]], "uzlit", "badiiy-k"],
  ["Янгиланаётган Конституция номли инфографик тўплам", [[277, 2]], "society", "badiiy-k"],
  ["Олтин балик", [[278, 5]], "kids", "badiiy-k"],
  ["Қиёмат Ч. Айтматов", [[279, 2]], "world", "badiiy-k"],
  ["Cambridge Lower Secondary Global Perspectives Stage 7 Teacher’s Book", [[280, 4]], "cambridge", "cambridge"],
  ["Cambridge Checkpoint Science Workbook 8", [[281, 28]], "cambridge", "cambridge"],
  ["\"Денгиздан эсган шабада\"39-жилд(лотин)", [[282, 1]], "world", "badiiy-k"],
  ["Севги изтироблари", [[283, 6]], "world", "badiiy-k"],
  ["Тазарру", [[284, 4]], "uzlit", "badiiy-k"],
  ["Математика", [[285, 4]], "school", "oquv"],
  ["Иван Ильични улими", [[286, 5]], "world", "badiiy-k"],
  ["Марияга пул керак", [[287, 8]], "world", "badiiy-k"],
  ["Жахон халк эртаклари", [[288, 4]], "kids", "badiiy-k"],
  ["Болалар учун макол топишмок шеърлар", [[289, 1]], "kids", "oquv"],
  ["Эртаклар яхшиликка етаклар Куёш ернинг пахлавони", [[290, 1]], "kids", "badiiy-k"],
  ["Юзма-юз Ч.Айтматов", [[291, 1]], "world", "badiiy-k"],
  ["Complete Chemistry for Cambridge IGCSE® & O Level Workbook", [[292, 28]], "cambridge", "cambridge"],
  ["Kurash", [[293, 2]], "arts", "badiiy-l"],
  ["Саъдий \"Бўстон\"", [[294, 1]], "world", "badiiy-k"],
  ["Шохнома", [[295, 5]], "world", "badiiy-k"],
  ["А.Орипов \"Эверес ва Уммон\"", [[296, 1]], "uzlit", "badiiy-k"],
  ["Саид Ахмад \"Уфқ\"", [[297, 5]], "uzlit", "badiiy-k"],
  ["\"Jamila\" Ch.Aytmatov", [[298, 5]], "world", "badiiy-l"],
  ["Попугай золотом кувшине", [[299, 1]], "kids", "badiiy-k"],
  ["Детство", [[300, 3]], "world", "badiiy-k"],
  ["Cambridge Checkpiont Lower Secondary Computing 9 Student’s Book Boost eBook 9781398371187", [[301, 14]], "cambridge", "cambridge"],
  ["Халкимизнинг розилиги бизнинг фаолиятимизга берилган энг", [[302, 3]], "society", "siyosiy"],
  ["9781108903417 Cambridge International AS & A Level Economics Coursebook with Digital Access Book Оригинальный учебник", [[303, 52]], "cambridge", "cambridge"],
  ["Кунчикар мамлакат хикоялари", [[304, 20]], "world", "badiiy-k"],
  ["9-sinf Rus tili", [[305, 5]], "school", "mahalliy"],
  ["Cambridge Checkpoint Mathematics Challenge Workbook 7", [[306, 28]], "cambridge", "cambridge"],
  ["Аёлга касида", [[308, 3]], "uzlit", "badiiy-k"],
  ["Хушқадам", [[309, 2]], "uzlit", "badiiy-k"],
  ["Енгил атлетика", [[310, 3]], "arts", "oquv"],
  ["Рус адабиёти дурдоналари \"Анна Каренина\",(2-китоб),17- жилд(узб/лотин).", [[311, 2]], "world", "badiiy-k"],
  ["Zamonaviy rus grammatikasi", [[312, 5]], "lang", "oquv"],
  ["Сехргар билан бола", [[313, 1]], "kids", "badiiy-k"],
  ["Вавилонлик энг бой одам", [[314, 6]], "science", "badiiy-k"],
  ["Улуг онанинг жанозаси", [[315, 4]], "world", "badiiy-k"],
  ["Зулмат ичра нур", [[316, 5]], "uzlit", "badiiy-k"],
  ["Хаётнинг беш тортиги Марк Твен", [[317, 1]], "world", "badiiy-k"],
  ["Тавба", [[318, 2]], "religion", "badiiy-k"],
  ["Дунёнинг ишлари лотин", [[319, 1]], "uzlit", "badiiy-k"],
  ["Уч мушкетер", [[320, 2]], "world", "badiiy-k"],
  ["Бир куни Зулфия опа билан", [[321, 1]], "uzlit", "badiiy-k"],
  ["Иблис девори Тохир Малик", [[322, 2]], "uzlit", "badiiy-k"],
  ["Шерлок Хомснинг сунги саргузаштлари", [[323, 1]], "world", "badiiy-k"],
  ["Ажал билан юзма юз", [[324, 3]], "uzlit", "badiiy-k"],
  ["Complete Chemistry for Cambridge IGCSE® & O Level Teacher Resource Pack", [[325, 4]], "cambridge", "cambridge"],
  ["Cambridge Checkpoint Science Coursebook 7", [[326, 4]], "cambridge", "cambridge"],
  ["\"Кунгилли учрашув\"46-жилд(лотин)", [[327, 1]], "world", "badiiy-k"],
  ["\"Кур мусикачи\"31-жилд", [[328, 1]], "world", "badiiy-k"],
  ["Ёлғончи ёр", [[329, 1]], "uzlit", "badiiy-k"],
  ["Марья краса долгая коса", [[330, 1]], "kids", "badiiy-k"],
  ["Икки кисса", [[331, 2]], "uzlit", "badiiy-k"],
  ["Янги Ўзбекистонда эркин ва фаровон яшайлик (лотин)", [[333, 1]], "society", "badiiy-k"],
  ["9781108921220 Cambridge International AS & A Level Business Coursebook with Digital Access Book Оригинальный учебниктф", [[334, 52]], "cambridge", "cambridge"],
  ["9781108947497 Cambridge IGCSE Biology practical Workbook", [[335, 56]], "cambridge", "cambridge"],
  ["Буюк юрт алломалари", [[336, 1]], "history", "badiiy-k"],
  ["Асирга татигулик кун", [[337, 2]], "uzlit", "badiiy-k"],
  ["Фасохат мулкининг сохибкирони (Ботирхон Акрамов)", [[338, 2]], "uzlit", "badiiy-k"],
  ["Кайсар кизнинг куйилиши", [[339, 2], [579, 2], [942, 5]], "world", "badiiy-k"],
  ["Кулаётган тоглар (Мангу кайлик)", [[340, 1]], "world", "badiiy-k"],
  ["Буюк 75", [[341, 6]], "history", "badiiy-k"],
  ["Рус адабиёти дурдоналари \"Кора кузлар\",10- китоб,(узб/лотин).", [[342, 2]], "world", "badiiy-k"],
  ["Probability & Statistics 1 for Cambridge International AS & A Level: Print & Online Student Book Pack", [[343, 28]], "cambridge", "cambridge"],
  ["Pure Mathematics 2 & 3 for Cambridge International AS & A Level: Print & Online Student Book Pack", [[344, 28]], "cambridge", "cambridge"],
  ["Ўткир Ҳошимов \"Дафтар ҳошиясидаги битиклар\"", [[345, 5]], "uzlit", "badiiy-k"],
  ["Кор куйинидаги лола", [[346, 6]], "uzlit", "badiiy-k"],
  ["Г.Гулом асарли", [[347, 3]], "uzlit", "badiiy-k"],
  ["Бир кунлик куналга", [[348, 3]], "uzlit", "badiiy-k"],
  ["Туй арафасида", [[349, 2]], "uzlit", "badiiy-k"],
  ["Хожимурод", [[351, 5], [725, 1], [938, 2]], "world", "badiiy-k"],
  ["Истиклол калдиргочлари", [[352, 4]], "history", "badiiy-k"],
  ["Телба келиннинг кундалиги", [[353, 2]], "uzlit", "badiiy-k"],
  ["Узбек адабиётшунослигининг икки маликаси", [[354, 2]], "uzlit", "badiiy-k"],
  ["Бунда булбул китоб укийди", [[356, 2]], "kids", "badiiy-k"],
  ["7-sinf rus tili", [[357, 6]], "school", "mahalliy"],
  ["Уч ип йигирувчи", [[358, 6]], "kids", "badiiy-k"],
  ["Робин Шарма энг сара асарлари", [[359, 12]], "science", "badiiy-k"],
  ["Хурмача полвон", [[360, 5]], "kids", "badiiy-k"],
  ["\"Bozatov Ilhomlari\" китоб", [[361, 20]], "uzlit", "badiiy-l"],
  ["\"Василий Тюркин\"", [[362, 1]], "world", "badiiy-k"],
  ["Спорт ва миллий ўйинлар (футбол)", [[363, 3]], "arts", "oquv"],
  ["\"Қора одам\"(узбек/лотин)36-жилд", [[364, 1]], "world", "badiiy-k"],
  ["\"Хаёт бустони\" 70-жилд", [[365, 1]], "world", "badiiy-k"],
  ["Соглом фарзанд-оила кувончи (лотин)", [[366, 6]], "science", "badiiy-k"],
  ["Бахтини йукотган гузал Лайло", [[367, 2]], "uzlit", "badiiy-k"],
  ["Хажвий хикоялар", [[368, 2], [401, 1]], "uzlit", "badiiy-k"],
  ["Узбек халк эртаклари Дехкон ва Айик", [[369, 3], [473, 3]], "kids", "badiiy-k"],
  ["Турсуной Содикова 5", [[370, 2]], "uzlit", "badiiy-k"],
  ["Марк Твен", [[371, 6]], "world", "badiiy-k"],
  ["Поднимите свой финансовый IQ", [[372, 5]], "science", "badiiy-k"],
  ["Италян халк эртаклари", [[373, 5]], "kids", "badiiy-k"],
  ["Хамелон", [[374, 4]], "world", "badiiy-k"],
  ["Отца и дети", [[375, 5]], "world", "badiiy-k"],
  ["Кувгиндаги кекса кирол", [[376, 7]], "world", "badiiy-k"],
  ["Яширин хазина", [[377, 5]], "kids", "badiiy-k"],
  ["Узбек халк эртаклари", [[378, 5]], "kids", "badiiy-k"],
  ["Узбек халк; эртаклари Мохир уста", [[379, 3]], "kids", "badiiy-k"],
  ["Қор маликаси", [[380, 5]], "kids", "badiiy-k"],
  ["Икки эшик ораси", [[381, 1], [744, 2]], "uzlit", "badiiy-k"],
  ["Қора шахзода", [[382, 1]], "world", "badiiy-k"],
  ["Pemberton Mathematics for Cambridge IGCSE 3rd edition student’s book", [[383, 56]], "cambridge", "cambridge"],
  ["Она бурининг хийласи", [[384, 2]], "kids", "badiiy-k"],
  ["Жахон тарихидаги сулола ва давлатлар 3-китоб", [[385, 3]], "history", "siyosiy"],
  ["2023 йил - Инсонга эътибор ва сифатли таълим йили китоби", [[386, 2]], "society", "siyosiy"],
  ["Кошинга теккизма каламни Амирий", [[387, 4]], "uzlit", "badiiy-k"],
  ["Oxford Bookworms Library Stage 3 Bestseller Pack (10)/ Оксфорд библиотека книжного червя Уровень 3 комплект", [[388, 3]], "english", "oxford"],
  ["Cambridge Checkpoint Science Teacher’s Resource 8", [[389, 4]], "cambridge", "cambridge"],
  ["Бадиий гимнастика спорт педагогик махоратини ошириш", [[390, 3]], "arts", "badiiy-k"],
  ["Probability & Statistics 2 for Cambridge International AS & A Level: Print & Online Student Book Pack", [[391, 28]], "cambridge", "cambridge"],
  ["Гарри Поттер ва ажал тухфалари 7", [[392, 2]], "world", "badiiy-k"],
  ["Чаёнлар сукмоги", [[393, 3]], "uzlit", "badiiy-k"],
  ["Дерза орти манзаралари", [[394, 5]], "uzlit", "badiiy-k"],
  ["Кайгу гули", [[395, 6]], "uzlit", "badiiy-k"],
  ["Адабиёт муаллими", [[396, 2]], "uzlit", "badiiy-k"],
  ["Атиргул угриси", [[397, 7]], "uzlit", "badiiy-k"],
  ["Бури угли", [[398, 5]], "uzlit", "badiiy-k"],
  ["Нурли тилаклар", [[399, 10]], "uzlit", "badiiy-k"],
  ["Эрк", [[400, 5], [686, 3]], "uzlit", "badiiy-k"],
  ["Жим Рон Энг сара асарлари", [[402, 1]], "science", "badiiy-k"],
  ["Тохир Малик \"Шайтанат\" 4.5", [[403, 1]], "uzlit", "badiiy-k"],
  ["Ер сайёраси энсиқлопедия", [[404, 5]], "lang", "oquv"],
  ["\"Me’mor \" Mirmuhsin", [[405, 10]], "uzlit", "badiiy-l"],
  ["Намоз полвон", [[406, 5]], "uzlit", "badiiy-k"],
  ["Рубаиий", [[407, 2]], "world", "badiiy-k"],
  ["Абдулла Кодирий кашфиёти", [[408, 2]], "uzlit", "badiiy-k"],
  ["Тулкинчанинг саргузатшлари (эртак-кисса, кайта нашр)", [[409, 2]], "kids", "badiiy-k"],
  ["Хумоюн ва Акбар", [[410, 1]], "uzlit", "badiiy-k"],
  ["Мажоз ва хакикат", [[411, 2]], "religion", "badiiy-k"],
  ["Узбек халк эртаклари Эгри билан тугри", [[412, 3]], "kids", "badiiy-k"],
  ["Оила энциклопедияси", [[413, 1]], "lang", "oquv"],
  ["Султон Жалолиддин Мангу берди", [[414, 2]], "history", "badiiy-k"],
  ["Энгилмас жангчи", [[415, 5]], "uzlit", "badiiy-k"],
  ["Икрорнома", [[416, 6], [788, 5]], "uzlit", "badiiy-k"],
  ["Тинчликни улуглаймиз", [[417, 7]], "society", "badiiy-k"],
  ["Феруза", [[418, 7]], "uzlit", "badiiy-k"],
  ["Сказки о билом", [[419, 2]], "kids", "badiiy-k"],
  ["Дилкушо такрорлар", [[420, 1]], "uzlit", "badiiy-k"],
  ["Cambridge Checkpoint Mathematics Teacher’s Resource 8", [[421, 4]], "cambridge", "cambridge"],
  ["Cambridge IGCSE Biology Coursebook", [[422, 28]], "cambridge", "cambridge"],
  ["Футбол", [[423, 3]], "arts", "oquv"],
  ["Саид Ахмад \"Қора кўз мажнун\"", [[424, 5]], "uzlit", "badiiy-k"],
  ["Роберт Киосаки Бой ота,камбағал ота", [[425, 5]], "science", "badiiy-k"],
  ["Дахшат А.Каххор", [[426, 5]], "uzlit", "badiiy-k"],
  ["Сунги раматик", [[427, 4]], "uzlit", "badiiy-k"],
  ["Навоий сухбатлари", [[428, 2], [889, 1]], "uzlit", "badiiy-k"],
  ["Жодугар ва малика", [[429, 3]], "kids", "badiiy-k"],
  ["Кайдасан болалилигим X Тухтабоев", [[430, 2]], "uzlit", "badiiy-k"],
  ["Янги таҳрирдаги Ўзбекистон Республикасининг Конституциясининг матни А4 форматдаги лотин тилида", [[431, 15]], "society", "siyosiy"],
  ["Cambridge IGCSE Combined and Co-ordinated Sciences Coursebook with Digital Acce", [[432, 24]], "cambridge", "cambridge"],
  ["Сказки под подушки 1", [[433, 1]], "kids", "badiiy-k"],
  ["Одамийлик киссаси", [[434, 5]], "uzlit", "badiiy-k"],
  ["Етти юлдуз", [[435, 4]], "uzlit", "badiiy-k"],
  ["Ғалаба боғи фалсафаси", [[436, 8]], "history", "badiiy-k"],
  ["Жарима батальени", [[437, 1]], "world", "badiiy-k"],
  ["Амур Темур сулоласи", [[438, 2]], "history", "badiiy-k"],
  ["Дафтар хошиясидаги битиклар", [[439, 6]], "uzlit", "badiiy-k"],
  ["Робин Шарма:Ўлсанг,ким йиғлайди", [[440, 5]], "science", "badiiy-k"],
  ["Малколм Гладуэлл: Зукколар ва ландовурлар", [[441, 5]], "science", "badiiy-k"],
  ["Йигит шундай булса Э.Малик", [[442, 2]], "science", "badiiy-k"],
  ["Халк огзаки ижоди Рустам", [[443, 2]], "uzlit", "badiiy-k"],
  ["Болалик хотираларим", [[444, 2]], "uzlit", "badiiy-k"],
  ["А.Чехов Семиз ва орик", [[445, 3], [1004, 1]], "world", "badiiy-k"],
  ["Эрк саодати", [[446, 3]], "uzlit", "badiiy-k"],
  ["Эртаклар яхшиликка етаклар Қирқ ёлгон", [[447, 1]], "kids", "badiiy-k"],
  ["Уткир зехнлилар китоби4", [[448, 2]], "science", "badiiy-k"],
  ["Янги Ўзбекистон тараққиёт стратегияси асосида демократик ислоҳотлар йўлини қатъий давом эттирамиз (кирил)", [[449, 1]], "society", "siyosiy"],
  ["Муваффакият сирлари", [[450, 1]], "science", "oquv"],
  ["Бури одам йили", [[451, 7]], "world", "badiiy-k"],
  ["Ибратли эртаклар", [[452, 8]], "kids", "badiiy-k"],
  ["\"Гулаг архипелаги\" 56 жилд", [[453, 1]], "world", "badiiy-k"],
  ["Анор", [[454, 5], [755, 6]], "uzlit", "badiiy-k"],
  ["500 харакат уйинлар", [[455, 1]], "arts", "oquv"],
  ["Ги Де Мопасан Туй совгаси", [[456, 1]], "world", "badiiy-k"],
  ["Туркистон: Россия Туркистон, Кукон, Бухоро ваГулжага", [[457, 2]], "history", "badiiy-k"],
  ["Халк бул элим М.Юсуф", [[458, 2]], "uzlit", "badiiy-k"],
  ["8-sinf Ona tili", [[459, 9]], "school", "mahalliy"],
  ["Никохсиз такилган узук", [[460, 1]], "uzlit", "badiiy-k"],
  ["Турсуной Содикова 1", [[461, 2]], "uzlit", "badiiy-k"],
  ["Cambridge International AS and A Chemistry Workbook", [[462, 28]], "cambridge", "cambridge"],
  ["Ўткир Ҳошимов \"Бахор қайтмайди\"", [[463, 5]], "uzlit", "badiiy-k"],
  ["Килич ботир", [[464, 1]], "kids", "badiiy-k"],
  ["Сир очилди", [[465, 5]], "uzlit", "badiiy-k"],
  ["Cambridge Lower Secondary Global Perspectives Stage 7 Learner’s Skills Book", [[466, 3]], "cambridge", "cambridge"],
  ["Cambridge International AS & A Level Global Perspectives & Research Digital Teacher’s Resource Access Card", [[467, 4]], "cambridge", "cambridge"],
  ["\"Амфибия-одам\"62-жилд(узбек/лотин)", [[468, 1]], "world", "badiiy-k"],
  ["Болалар учун Энисклопедия", [[469, 1]], "lang", "oquv"],
  ["\"Urush va Tinchlik \" 3-4 kitob", [[470, 5]], "world", "badiiy-l"],
  ["Сепсиз киз", [[471, 8]], "world", "badiiy-k"],
  ["Америка фожиаси", [[472, 4]], "world", "badiiy-k"],
  ["Мухаммад Юсуф Алёрим қолур", [[474, 1]], "uzlit", "badiiy-k"],
  ["Уолтер Айзексон: Стив Жобс", [[475, 5]], "history", "badiiy-k"],
  ["Тилга кирган балик", [[476, 1], [877, 1]], "kids", "badiiy-k"],
  ["Диёнат О.Ёкубов", [[477, 1]], "uzlit", "badiiy-k"],
  ["STARTING Engilish, 3-синф (К.Инагамова)", [[478, 2]], "school", "oquv"],
  ["Инглиз-узбек-рус расмли лугат 3.Бутаев", [[479, 2]], "lang", "oquv"],
  ["8-sinf Rus tili", [[480, 9]], "school", "mahalliy"],
  ["Пиноккионинг бошидан кечирганлари", [[481, 3]], "kids", "badiiy-k"],
  ["Рус адабиёти дурдоналари \"Овчининг хотиралари\"12- жилд(узб/лотин).", [[482, 3]], "world", "badiiy-k"],
  ["\"Choliqushi \" P.N.G", [[483, 5]], "world", "badiiy-l"],
  ["Хунарли хор булмасин", [[484, 2]], "arts", "badiiy-k"],
  ["Уч юз олтмиш турт кун (янги натр)", [[485, 1]], "uzlit", "badiiy-k"],
  ["Окшом эртаклари4", [[486, 10]], "kids", "badiiy-k"],
  ["Жирафа нечун хафа", [[487, 2]], "kids", "badiiy-k"],
  ["Бухоро хунармандчилиги дурдоналари", [[488, 1]], "arts", "oquv"],
  ["Толзордан эсган шамол", [[489, 6]], "uzlit", "badiiy-k"],
  ["Юлдузли тунлар", [[490, 3], [993, 1]], "uzlit", "badiiy-k"],
  ["Бу ерларда хаёт бошкча", [[491, 5]], "world", "badiiy-k"],
  ["Хазиналар ороли", [[493, 2]], "world", "badiiy-k"],
  ["Шоир севгиси", [[494, 8]], "uzlit", "badiiy-k"],
  ["Янги таҳрирдаги Ўзбекистон Республикасининг Конституциясининг матни А5 форматдаги лотин тилида", [[495, 15]], "society", "siyosiy"],
  ["9781316637425 Cambridge Checkpoint Mathematics Challenge Workbook 8", [[496, 4]], "cambridge", "cambridge"],
  ["7-sinf tasviriy san’at", [[497, 6]], "school", "mahalliy"],
  ["Мухаммад Юсуф Халима энам аллалари", [[498, 5]], "uzlit", "badiiy-k"],
  ["Марелло", [[499, 5]], "world", "badiiy-k"],
  ["Киёмат", [[500, 6]], "world", "badiiy-k"],
  ["Халоват Т.Малик", [[502, 2]], "uzlit", "badiiy-k"],
  ["Билимли авлод - буюк келажакнинг, тадбиркор хапк - фаровон", [[503, 4]], "society", "badiiy-k"],
  ["Табобат уммонидан томчилар (Шахрбий)", [[504, 1]], "science", "badiiy-k"],
  ["Шаркона тарбия 2", [[505, 1], [850, 1, "oquv"]], "science", "badiiy-k"],
  ["9-sinf Chizmachilik", [[506, 5]], "school", "mahalliy"],
  ["9-sinf Geografiya", [[507, 5]], "school", "mahalliy"],
  ["О.Генри \"Ишбилармон кишилар\"", [[508, 1]], "world", "badiiy-k"],
  ["Ойнинг олтин уроги (лотин, кайта нашр)", [[509, 2]], "kids", "badiiy-k"],
  ["Тасодифий ихтиролар", [[510, 5]], "science", "oquv"],
  ["Титраётган тог", [[511, 5]], "world", "badiiy-k"],
  ["Мансаб пилла пояси", [[512, 1]], "uzlit", "badiiy-k"],
  ["Эски уйдаги хайкал", [[513, 1]], "kids", "badiiy-k"],
  ["\"Alisherning yoshligi\"Oybek", [[514, 5]], "uzlit", "badiiy-l"],
  ["Зулмат диёрида", [[515, 2]], "world", "badiiy-k"],
  ["Халк огзаки ижоди Равшан", [[516, 2]], "uzlit", "badiiy-k"],
  ["Cambridge Lower Secondary Computing Student’s Book 8 Код ISBN: 9781398369795", [[517, 14]], "cambridge", "cambridge"],
  ["9781108744539 Cambridge IGCSE Physics practical Workbook", [[518, 8]], "cambridge", "cambridge"],
  ["8-sinf Geografiya", [[519, 9]], "school", "mahalliy"],
  ["Утган кунлар лотин", [[520, 1]], "uzlit", "badiiy-k"],
  ["Энциклопедия Юнного умника Автомобили", [[521, 2]], "lang", "badiiy-k"],
  ["Турсуной Содикова 6", [[522, 2]], "uzlit", "badiiy-k"],
  ["Абадият конуни", [[523, 5]], "world", "badiiy-k"],
  ["Гурбатда гариб", [[524, 5]], "uzlit", "badiiy-k"],
  ["Cambridge Checkpoint Mathematics Coursebook 9", [[525, 28]], "cambridge", "cambridge"],
  ["\"Гилоф бандаси\"25-жилд(узбек/лотин)", [[526, 1]], "world", "badiiy-k"],
  ["Cambridge International AS and A Level Physics,", [[527, 28]], "cambridge", "cambridge"],
  ["Cambridge International AS & A Level Global Perspectives & Research Coursebook with Digital Access (2 Years)", [[528, 21]], "cambridge", "cambridge"],
  ["Mindset for IELTS CPT", [[529, 1]], "cambridge", "cambridge"],
  ["Cambridge International AS and A Chemistry", [[530, 28]], "cambridge", "cambridge"],
  ["Чарли ва шоколанд фабрикаси", [[531, 5]], "kids", "badiiy-k"],
  ["Хиёнат кучаси", [[532, 2]], "uzlit", "badiiy-k"],
  ["Темур тузуклари", [[533, 10], [673, 6]], "history", "badiiy-k"],
  ["Гугуценинг саргузаштлари", [[534, 10]], "kids", "badiiy-k"],
  ["Самарканд ёхуд зулматда йуколган зиёни излаб... (кирил, янги", [[535, 1]], "uzlit", "badiiy-k"],
  ["Карогимда гуллайди В АТАН (Ахтамкули)", [[536, 2]], "world", "badiiy-k"],
  ["Унта негр боласи", [[537, 3]], "world", "badiiy-k"],
  ["Узбек халк эртаклари Мохир уста", [[538, 3]], "kids", "badiiy-k"],
  ["Энциклопедия Юнного умника Динозавры", [[539, 2]], "lang", "badiiy-k"],
  ["Сунги нидо", [[540, 3]], "uzlit", "badiiy-k"],
  ["Иккинчи сеансга чипта", [[541, 5]], "uzlit", "badiiy-k"],
  ["Менинг номаълум сохиб жамолим", [[542, 6]], "uzlit", "badiiy-k"],
  ["Буюрмаган бойлик", [[543, 10]], "uzlit", "badiiy-k"],
  ["Узбек халк; эртаклари Акл ва бойлик", [[544, 3]], "kids", "badiiy-k"],
  ["Юнон-Рим кураши", [[545, 3]], "arts", "badiiy-k"],
  ["Амур Темур сулоласи П.Равшанов", [[546, 1]], "history", "badiiy-k"],
  ["Гўрўғлининг туғилиши Халқ оғзаки ижоди", [[547, 1]], "uzlit", "badiiy-k"],
  ["Урушнинг аёлдан йирок киёфаси", [[548, 2]], "world", "badiiy-k"],
  ["Суз латофати", [[549, 3]], "lang", "badiiy-k"],
  ["Ок кема", [[550, 4], [840, 3]], "world", "badiiy-k"],
  ["Амир Темур Испания элчиси нигохида", [[551, 6]], "history", "badiiy-k"],
  ["Бевафо куп экан", [[552, 6]], "uzlit", "badiiy-k"],
  ["\"Xamsa\" A.Navoiy", [[553, 10]], "uzlit", "badiiy-l"],
  ["Кошинга текизмагин каламни", [[554, 4]], "uzlit", "badiiy-k"],
  ["Бизнинг шахарда угри йук", [[555, 7]], "uzlit", "badiiy-k"],
  ["Мунгли кузлар Х.Тухтабоев", [[556, 1]], "uzlit", "badiiy-k"],
  ["Бобурнома лотин юмшок", [[557, 2]], "uzlit", "badiiy-k"],
  ["Cambridge Checkpiont Lower Secondary Computing 8 Student’s Book Boost eBook 9781398371156", [[558, 26]], "cambridge", "cambridge"],
  ["Литературная шкатулка \"Чтение в начальной школе\", №1", [[559, 1]], "kids", "badiiy-k"],
  ["Легенда и мифы народов мира \"Боги Олимпа\"", [[560, 1]], "world", "badiiy-k"],
  ["ХОББИТ, или туда и обратно", [[561, 1]], "world", "badiiy-k"],
  ["Ака -ука грим эртаклари Ялков тукувчи", [[562, 1]], "kids", "badiiy-k"],
  ["Болалар учуй топишмоклар Зарчечак", [[563, 2]], "kids", "oquv"],
  ["Догистон халк эртаклари", [[564, 5]], "kids", "badiiy-k"],
  ["Том тоганинг кулбаси 1-2 китоб", [[565, 8]], "world", "badiiy-k"],
  ["Диалоглар ва матнлар", [[566, 1]], "lang", "oquv"],
  ["Узбек халд эртаклари Иркит Айикча", [[567, 1]], "kids", "badiiy-k"],
  ["Хушкадам", [[568, 2]], "uzlit", "badiiy-k"],
  ["Тиббий кимё, 1-кисм (лотин)", [[570, 2]], "school", "oquv"],
  ["Рухлар исёни", [[571, 4]], "uzlit", "badiiy-k"],
  ["Тошбаканинг уйи", [[572, 2]], "kids", "badiiy-k"],
  ["Ўзбекистон Республикасининг Меҳнат кодекси", [[573, 1]], "society", "siyosiy"],
  ["Тарбия", [[574, 26]], "science", "mahalliy"],
  ["Узбек тилининг изохли лугати 5 жилдлик китоби (хар бир туплам 5дона китобдан иборат)", [[575, 1]], "lang", "oquv"],
  ["Географик кашфиётлар энсиқлопедия", [[576, 5]], "lang", "oquv"],
  ["\"Men anglagan hayot\"J.London", [[577, 5]], "world", "badiiy-l"],
  ["Ден Браун:Рақамли қалъа", [[578, 5]], "world", "badiiy-k"],
  ["Такдир уйинлар ёхуд курган кечирганларим", [[580, 1]], "history", "badiiy-k"],
  ["Алкимёгар", [[581, 5]], "world", "badiiy-k"],
  ["Талваса", [[582, 2]], "uzlit", "badiiy-k"],
  ["\"Mindset for IELTS Level 3 Student’s Book with Testbank and Online Modules An Official Cambridge IELTS Course\"", [[583, 28]], "cambridge", "cambridge"],
  ["Гарри Поттер ва қақнус ордени", [[584, 2]], "world", "badiiy-k"],
  ["Garri Poter va ajal tuhfasi", [[585, 5]], "world", "badiiy-l"],
  ["Тушлар олами", [[586, 4]], "science", "badiiy-k"],
  ["Олтин кавушча", [[587, 5]], "kids", "badiiy-k"],
  ["Диктант изложения", [[588, 4]], "school", "oquv"],
  ["Мухаммад Юсуф Айтилмаган қўшиқлар", [[589, 1]], "uzlit", "badiiy-k"],
  ["\"Chinor \" A.Muxtor", [[590, 5]], "uzlit", "badiiy-l"],
  ["Севги шундай навбахорки", [[591, 5]], "uzlit", "badiiy-k"],
  ["Балдан сунг", [[592, 3]], "world", "badiiy-k"],
  ["Шифокор табиат асал ва сут", [[593, 5]], "science", "badiiy-k"],
  ["Пахлавой Махмуд Пурёрвалий", [[594, 2]], "uzlit", "badiiy-k"],
  ["Остров сокровищ (переиздание)", [[595, 1]], "world", "badiiy-k"],
  ["Нафосат фалсафаси Эстетика А.Шеров", [[596, 2]], "science", "oquv"],
  ["Кутилмаган вокеа", [[597, 1]], "uzlit", "badiiy-k"],
  ["Улугбек хазинаси", [[598, 2]], "uzlit", "badiiy-k"],
  ["\"Алгимёгар\"", [[599, 1]], "world", "badiiy-k"],
  ["Pure Mathematics 1 for Cambridge International AS & A Level: Print & Online Student Book Pack", [[600, 28]], "cambridge", "cambridge"],
  ["\"Qissasi Rabg‘uziy\" Rabg‘uziy", [[601, 5]], "uzlit", "badiiy-l"],
  ["Шерлок Холмс хакидаги хикоялар", [[602, 1]], "world", "badiiy-k"],
  ["8-sinf Biologiya", [[603, 9]], "school", "mahalliy"],
  ["Pemberton Mathematics for Cambridge IGCSE Teacher Resource Pack: Extended 3rd Edition", [[604, 4]], "cambridge", "cambridge"],
  ["Oxford Bookworms Library Stage 2 Bestseller Pack (10)=30", [[605, 3]], "english", "oxford"],
  ["Cambridge Checkpoint Science Workbook 9", [[606, 28]], "cambridge", "cambridge"],
  ["Cambridge IGCSE™ Biology Digital Teacher’s Resource Access Card", [[607, 2], [1550, 2]], "cambridge", "cambridge"],
  ["\"Илтижо\" 54 жилд", [[608, 1]], "world", "badiiy-k"],
  ["Алишер Навоий", [[609, 5]], "uzlit", "badiiy-k"],
  ["Аждодларимиз фожиаси", [[610, 5]], "history", "badiiy-k"],
  ["Аплесин киз", [[611, 4]], "kids", "badiiy-k"],
  ["Узбек халк эртаклари (юмшок)", [[612, 7]], "kids", "badiiy-k"],
  ["Синфдан ташқари ўқиш китоби 3", [[613, 1]], "school", "oquv"],
  ["Усимликлар оламига саёхат", [[614, 1]], "science", "oquv"],
  ["Лобо", [[615, 2], [767, 1]], "world", "badiiy-k"],
  ["9781107613331 Cambridge Checkpoint Science Coursebook 7", [[616, 24]], "cambridge", "cambridge"],
  ["9781108909150 Cambridge International AS & A Level Global Perspectives & Research Coursebook with Digital Access (2 Years)", [[617, 35]], "cambridge", "cambridge"],
  ["Жек Лондон Шимол хикоялари", [[618, 1]], "world", "badiiy-k"],
  ["Осмон кукми зангори", [[620, 2]], "uzlit", "badiiy-k"],
  ["Сув ости маликаси", [[621, 1]], "kids", "badiiy-k"],
  ["Хатар чангалида", [[622, 1]], "uzlit", "badiiy-k"],
  ["Ёш вёртернинг изтироблари", [[623, 2], [768, 1]], "world", "badiiy-k"],
  ["Робинзон Крузо", [[624, 2]], "world", "badiiy-k"],
  ["9-sinf Kimyo", [[625, 5]], "school", "mahalliy"],
  ["Complete Physics for Cambridge – third edition Revision Guide", [[626, 1]], "cambridge", "cambridge"],
  ["Анвар Обиджон", [[627, 1]], "kids", "badiiy-k"],
  ["Рус адабиёти дурдоналари \"Русияда ким яхши яшайди?\",8- жилд(узб/лотин).", [[628, 2]], "world", "badiiy-k"],
  ["Maugli", [[629, 5]], "kids", "badiiy-l"],
  ["Узбек болалар адиблари", [[630, 20]], "kids", "oquv"],
  ["Соглом фарзанд оила кувончи", [[631, 6]], "science", "oquv"],
  ["Ажойиб овчи", [[632, 5]], "kids", "badiiy-k"],
  ["Избраное", [[633, 6]], "world", "oquv"],
  ["Сехрли юлдуз", [[634, 6]], "kids", "badiiy-k"],
  ["Асал даволар хазинаси", [[635, 1]], "science", "oquv"],
  ["Халқ бўл элим М.Юсуф", [[636, 1]], "uzlit", "badiiy-k"],
  ["Ирвинг Шоу Ёзги куйлакдаги кизлар", [[637, 1]], "world", "badiiy-k"],
  ["Русские народные сказки 1", [[638, 1]], "kids", "badiiy-k"],
  ["Немис мутафаккирларининг хикматлари (узб/немис)", [[639, 1]], "science", "oquv"],
  ["\"O‘z yurtingdan ayrilma \" Maxtumquli", [[640, 5]], "world", "badiiy-l"],
  ["Уйимни соғиндим", [[641, 5]], "uzlit", "badiiy-k"],
  ["Зулм ва мухаббат", [[642, 2]], "uzlit", "badiiy-k"],
  ["Горио ота", [[643, 2]], "world", "badiiy-k"],
  ["Одатнома 2-китоб", [[644, 1]], "science", "oquv"],
  ["Набор кодексов (Солик кодекси)", [[645, 1]], "society", "siyosiy"],
  ["Мунгли кўзлар", [[646, 2]], "uzlit", "badiiy-k"],
  ["8-sinf Chizmachilik", [[648, 9]], "school", "mahalliy"],
  ["Complete Chemistry for Cambridge IGCSE® & O Level Revision Guide", [[649, 56]], "cambridge", "cambridge"],
  ["Oxford Bookworms Library Stage 6 Bestseller Pack (8)=24", [[650, 3]], "english", "oxford"],
  ["Essential Chemistry for Cambridge IGCSE by Roger Norris & Lawrie Ryan", [[651, 28]], "cambridge", "cambridge"],
  ["Мурожаатнома", [[652, 1]], "society", "siyosiy"],
  ["Никоб", [[653, 6]], "uzlit", "badiiy-k"],
  ["Сирли гувох", [[654, 1]], "world", "badiiy-k"],
  ["Инглизча-Русча-Узбекча расмли лугат", [[655, 4], [925, 4]], "lang", "oquv"],
  ["Cambridge Checkpoint Mathematics Teacher’s Resource 7", [[656, 4]], "cambridge", "cambridge"],
  ["\"Одам бўлиш қийин\"", [[657, 1]], "uzlit", "badiiy-k"],
  ["\"Qutadg‘u biligi\"Y.X.Xojib", [[658, 5]], "uzlit", "badiiy-l"],
  ["\"Yer sayyorasi\" G.M.Abakumova", [[659, 5]], "science", "badiiy-l"],
  ["Cambridge International AS and A Level Computer Science Coursebook with Cambridge Elevate Edition (2 Years)", [[660, 4]], "cambridge", "cambridge"],
  ["Гарри Поттер ва махфий хона", [[661, 2]], "world", "badiiy-k"],
  ["Шавкат Мирзиёев \"Буюк келажагимизни мард ва олижаноб халқимиз билан қурамиз\"", [[662, 3]], "society", "siyosiy"],
  ["Марк Менсон:Бепарволикнинг нозик санъати", [[663, 5]], "science", "oquv"],
  ["Навоий Ойбек", [[664, 2]], "uzlit", "badiiy-k"],
  ["Бева", [[665, 2]], "uzlit", "badiiy-k"],
  ["Кора кузлар", [[666, 5]], "uzlit", "badiiy-k"],
  ["Оловли гулдаста", [[667, 1]], "uzlit", "badiiy-k"],
  ["Янги Ўзбекистон тараққиёт стратегияси (лотин)", [[668, 1]], "society", "siyosiy"],
  ["9-sinf iqtisod", [[669, 5]], "school", "mahalliy"],
  ["Нурли мангулик (Абдукаххор Иброхимов)", [[670, 4]], "uzlit", "badiiy-k"],
  ["Мушкин кошининг хайъати (Э.Очилов)", [[671, 2]], "uzlit", "badiiy-k"],
  ["Граф Монте Кристо", [[672, 4]], "world", "badiiy-k"],
  ["Ўзбекистон иккинчи жаҳон уруши даврида (лотин)", [[675, 2]], "history", "siyosiy"],
  ["\"Тинч Дон\" 4 китобли роман,4- китоб", [[676, 1]], "world", "badiiy-k"],
  ["\"Тинч Дон\"(2китобли роман.2-китоб)42-жилд(лотин)", [[677, 1]], "world", "badiiy-k"],
  ["Рус адабиёти дурдоналари \"Диканка кишлоги окшомлари\",6- китоб,(узб/лотин).", [[678, 3]], "world", "badiiy-k"],
  ["Cambridge International AS and A level Biology Coursebook", [[679, 28]], "cambridge", "cambridge"],
  ["Асқад Мухтор Чинор", [[680, 5]], "uzlit", "badiiy-k"],
  ["Внекласный чтения", [[681, 1]], "kids", "badiiy-k"],
  ["Хожи Муин", [[682, 4]], "uzlit", "badiiy-k"],
  ["Сафо айвони", [[683, 4]], "uzlit", "badiiy-k"],
  ["Ҳенри Форд: Менинг ҳаётим", [[684, 5]], "history", "badiiy-k"],
  ["Осмон остидаги сир", [[685, 2]], "uzlit", "badiiy-k"],
  ["Алгебра", [[687, 10]], "school", "badiiy-k"],
  ["Надо иметь чуство юмора", [[688, 4]], "world", "badiiy-k"],
  ["Етти мажлис", [[689, 5]], "religion", "badiiy-k"],
  ["Оила", [[690, 5], [940, 10, "badiiy-k"]], "science", "oquv"],
  ["Бадминтон", [[691, 3]], "arts", "oquv"],
  ["Бахоуддин Накдшбанд", [[692, 2]], "religion", "badiiy-k"],
  ["Еттинчи курбон", [[693, 2]], "uzlit", "badiiy-k"],
  ["Уткир зехнлилар китоби1", [[694, 2]], "science", "oquv"],
  ["Cambridge Checkpoint Lower Secondary Computing Student’s Book Boost eBook Уровень: 7,8,9 А", [[695, 12]], "cambridge", "cambridge"],
  ["Литературная шкатулка \"Чтение в начальной школе\", №3", [[696, 1]], "kids", "oquv"],
  ["Литературная шкатулка \"Чтение в начальной школе\", №2", [[697, 1]], "kids", "oquv"],
  ["Киме олий укув юртларига кирувчи абитуриентлар учун", [[698, 2]], "school", "oquv"],
  ["Гизоли газал", [[700, 5]], "uzlit", "badiiy-k"],
  ["Иблислар", [[701, 2]], "world", "badiiy-k"],
  ["Қобуснома Қайқовус", [[702, 1]], "world", "badiiy-k"],
  ["The Official Cambridge Guide to IELTS Student’s Book", [[703, 28]], "cambridge", "cambridge"],
  ["Ҳайвонларнинг ажойиб олами энц", [[704, 4]], "science", "badiiy-k"],
  ["Юлдузлар Айбдор", [[705, 5]], "world", "badiiy-k"],
  ["Афсун", [[706, 2]], "uzlit", "badiiy-k"],
  ["Бир виждон уйгонур", [[707, 5]], "uzlit", "badiiy-k"],
  ["Шайтанат", [[708, 10]], "uzlit", "badiiy-k"],
  ["Дустлар орттириш ва одамларга таъсир утказиш хусусида", [[709, 5]], "science", "oquv"],
  ["Oxford Bookworms Library Stage 1 Bestseller Pack (10)=30", [[710, 3]], "english", "oxford"],
  ["Cambridge Checkpoint Science Teacher’s Resource 7", [[711, 4]], "cambridge", "cambridge"],
  ["Ўзбекистон Республикасининг Қизил китоби I", [[712, 1]], "science", "oquv"],
  ["Зулфия \"Бахор келди сени сўроқлаб\"", [[713, 1]], "uzlit", "badiiy-k"],
  ["\"Qiziqarli geografiya\" F.Nazarova", [[714, 20]], "science", "oquv"],
  ["Зарбулмасал", [[715, 5]], "uzlit", "badiiy-k"],
  ["Зураки никох", [[716, 1]], "uzlit", "badiiy-k"],
  ["Соябон", [[717, 1]], "uzlit", "badiiy-k"],
  ["\"Fozil odamlar shahri\" Farobiy", [[718, 5]], "science", "badiiy-l"],
  ["Хаммаси расво", [[719, 5]], "uzlit", "badiiy-k"],
  ["Анна Каренина1-4", [[720, 1]], "world", "badiiy-k"],
  ["Сказки под подушки 3", [[721, 2]], "kids", "badiiy-k"],
  ["Зумрад ва киммат", [[722, 2]], "kids", "badiiy-k"],
  ["Донишманд бобо эртаклари", [[723, 10]], "kids", "badiiy-k"],
  ["Рухият алифбоси", [[724, 4]], "uzlit", "oquv"],
  ["Хамса А.Навоий", [[726, 2]], "uzlit", "badiiy-k"],
  ["Cambridge IGCSE level Computer Science Second Edition coursebook(2years) 9781398318281", [[727, 28]], "cambridge", "cambridge"],
  ["Янги таҳрирдаги Ўзбекистон Республикасининг Конституциясининг матни А5 форматдаги кирил тилида", [[728, 15]], "society", "siyosiy"],
  ["М.Юсуф \"Алёрум қолур\"", [[729, 1]], "uzlit", "badiiy-k"],
  ["\"Mindset for IELTS Level 3 Teacher’s Book with Class Audio", [[730, 4]], "cambridge", "cambridge"],
  ["\"So‘z chamani\" Zulfiya", [[731, 5]], "uzlit", "badiiy-l"],
  ["So‘z chamani.A.Oripov", [[732, 5]], "uzlit", "badiiy-l"],
  ["Сунгги илтижо (Юсуф Файзулло)", [[733, 2]], "uzlit", "badiiy-k"],
  ["Funny english", [[734, 2]], "lang", "oquv"],
  ["Набор кодексов (Мехнат кодекси)", [[735, 3]], "society", "siyosiy"],
  ["Америка фожеаси 1", [[736, 2]], "world", "badiiy-k"],
  ["Қайта туғилган бола", [[737, 2]], "uzlit", "badiiy-k"],
  ["Жахон тарихи кадимги шарк", [[738, 2]], "history", "badiiy-k"],
  ["Complete Physics for Cambridge – third edition Teacher Resource Pack", [[739, 1]], "cambridge", "cambridge"],
  ["Ватан согинчи", [[740, 5]], "uzlit", "badiiy-k"],
  ["Жахонгир", [[741, 5]], "uzlit", "badiiy-k"],
  ["Детиктив хикоялар", [[742, 5]], "world", "badiiy-k"],
  ["Она тили савлол жавоблар", [[743, 3]], "lang", "oquv"],
  ["Сукмокдаги сукир саргузаштлари", [[745, 8]], "kids", "badiiy-k"],
  ["Рассказы и басни для детей", [[746, 1]], "kids", "badiiy-k"],
  ["Эртаклар яхшиликка етаклар Бури билан мерган", [[747, 1]], "kids", "badiiy-k"],
  ["8-sinf Jaxon tarixi", [[748, 9]], "school", "mahalliy"],
  ["Турсуной Содикова 2", [[749, 2]], "uzlit", "badiiy-k"],
  ["Ш.Мирзиёев Нияти улуг халкнинг иши хам улуг хаёти ёруг ва келажаги фаравон булади", [[750, 6]], "society", "siyosiy"],
  ["Гаройиб скрипка", [[751, 4]], "kids", "badiiy-k"],
  ["Эркин Вохидов Ватан соғинчи", [[752, 1]], "uzlit", "badiiy-k"],
  ["Алишер Навоий асарларида фалаккиёт сирлари", [[753, 1]], "uzlit", "badiiy-k"],
  ["Легенды, мифы, факты Востока (внеклассное чтение по", [[754, 1]], "history", "oquv"],
  ["Баликлар оламига саёхат", [[756, 1]], "science", "badiiy-k"],
  ["Аёллар камок хонасига мактублар", [[757, 1]], "uzlit", "badiiy-k"],
  ["Тенг тенги билан бахтлидир", [[758, 2]], "uzlit", "badiiy-k"],
  ["Иблис салтанати2", [[759, 2]], "uzlit", "badiiy-k"],
  ["\"Ака-ука Карамазовлар\"(узбек/лотин)", [[760, 1]], "world", "badiiy-k"],
  ["\"Санников ери\" 65 жилд", [[761, 1]], "world", "badiiy-k"],
  ["Тоғай Мурод Сайланма", [[762, 5]], "uzlit", "badiiy-k"],
  ["Хазрати Пахловон ота хикоятлари", [[763, 15]], "religion", "badiiy-k"],
  ["Хикматлар ва хикоялар", [[764, 6]], "science", "badiiy-k"],
  ["Болалар учун тез айтишлар Зарчечак", [[765, 1]], "kids", "oquv"],
  ["Кумуш ёгдулар", [[766, 1]], "uzlit", "badiiy-k"],
  ["Жахон тарихи янги давр XV1-XVIII аерлар, 1-кисм (Шухрат Эргашев)", [[769, 2]], "history", "oquv"],
  ["9781108790567 Cambridge Lower Secondary Global Perspectives Stage 9 Learner’s Skills Book", [[770, 28]], "cambridge", "cambridge"],
  ["Ўзбекистон Республикасининг Қизил китоби II", [[771, 1]], "science", "oquv"],
  ["Шайтанат 1,2,3", [[772, 1]], "uzlit", "badiiy-k"],
  ["Тохир Малик \"Шайтанат\"1.2.3", [[773, 1]], "uzlit", "badiiy-k"],
  ["Эрнест Миллер Ҳеменгуей Алвидо қурол", [[774, 5]], "world", "badiiy-k"],
  ["Qiziqarli fizika", [[775, 5]], "science", "fan"],
  ["Халк огзаки ижоди Кунтугмиш", [[776, 2]], "uzlit", "badiiy-k"],
  ["Кумуш лаган савдогари", [[777, 5]], "uzlit", "badiiy-k"],
  ["Номи чикмаган хотин (лотин, кайта нашр)", [[778, 2]], "uzlit", "badiiy-k"],
  ["Қутлуғ қон Ойбек", [[779, 1]], "uzlit", "badiiy-k"],
  ["Яримта нухат", [[780, 1], [978, 1]], "kids", "badiiy-k"],
  ["Одам уғрилари", [[781, 1]], "world", "badiiy-k"],
  ["От кишнаган окшом", [[782, 2]], "uzlit", "badiiy-k"],
  ["9781108790512 Cambridge Lower Secondary Global Perspectives Stage 7 Learner’s Skills Book", [[783, 25]], "cambridge", "cambridge"],
  ["Бир хумча олтин", [[784, 1]], "kids", "badiiy-k"],
  ["45-майдон", [[785, 2]], "uzlit", "badiiy-k"],
  ["6 тилда расмли мавзули лугат", [[786, 1]], "lang", "oquv"],
  ["Ёзувчининг бахти ва бахтсизлиги", [[787, 2]], "uzlit", "badiiy-k"],
  ["Хукумдорнинг каргиши", [[789, 2]], "uzlit", "badiiy-k"],
  ["Complete Global Perspectives for Cambridge IGCSE® & O Level Teacher Guide", [[790, 4]], "cambridge", "cambridge"],
  ["Complete Computer Science for Cambridge IGCSE® & O Level Teacher Guide by Alison Page and David Waters", [[791, 4]], "cambridge", "cambridge"],
  ["Хуркитилган туш", [[792, 4]], "uzlit", "badiiy-k"],
  ["Ш.Мирзиёев 1 китоби", [[793, 5]], "society", "siyosiy"],
  ["Зарубежный писатели", [[794, 1]], "world", "oquv"],
  ["Complete Global Perspectives for Cambridge IGCSE", [[795, 56]], "cambridge", "cambridge"],
  ["\"Инсонга олкиш. Орзулар салтанати\" 67-жилд", [[796, 1]], "world", "badiiy-k"],
  ["Garri Poter va hikmatlar toshi", [[797, 5]], "world", "badiiy-l"],
  ["Ярим миллион долларлик килмиш", [[798, 1]], "world", "badiiy-k"],
  ["Узбечка", [[799, 2]], "uzlit", "oquv"],
  ["Узбегим", [[800, 2]], "uzlit", "oquv"],
  ["Энг кадимги хикматлар", [[801, 1], [981, 6]], "science", "badiiy-k"],
  ["Хожа Ахрор Валий (3.Исхакова)", [[802, 2]], "religion", "badiiy-k"],
  ["Болалик", [[803, 4]], "uzlit", "badiiy-k"],
  ["Ур тукмок", [[804, 5], [848, 1]], "kids", "badiiy-k"],
  ["Cambridge Checkpoint Mathematics Practice book 8", [[805, 5]], "cambridge", "cambridge"],
  ["Cambridge Checkpoint Mathematics Practice book 9", [[806, 28]], "cambridge", "cambridge"],
  ["\"Олтинчи палата\"26-жилд(лотин)", [[807, 1]], "world", "badiiy-k"],
  ["Рус адабиёти дурдоналари \"Улик Жонлар,5- китоб,(узб/лотин).", [[808, 2]], "world", "badiiy-k"],
  ["Гарри Поттер ва олов қубоки", [[809, 2]], "world", "badiiy-k"],
  ["Boy bola,kambag‘al bola", [[810, 5]], "uzlit", "badiiy-l"],
  ["Жахон мамлакатлари", [[811, 1]], "lang", "oquv"],
  ["Хаёлимда булдинг узун кун Х.Олимжон", [[812, 1]], "uzlit", "badiiy-k"],
  ["Набирамга мактублар", [[813, 2]], "science", "badiiy-k"],
  ["Четдаги одам", [[814, 5]], "world", "badiiy-k"],
  ["10 дан ортиқ қоида", [[815, 5]], "science", "oquv"],
  ["Аскар бола", [[816, 4]], "kids", "badiiy-k"],
  ["C++ Tili Asoslari (Amaliy Qo‘llanma A11+) (А4.5 Yumshoq)-1", [[818, 10]], "science", "oquv"],
  ["МАУГЛИ (лотин)", [[819, 2]], "kids", "badiiy-k"],
  ["Навоий газалиёти талкинлари", [[820, 1]], "uzlit", "badiiy-k"],
  ["Алишер Навоий \"Избранное\" (переиздание)", [[821, 2]], "uzlit", "badiiy-k"],
  ["Богбоннинг пушаймони", [[822, 2]], "kids", "badiiy-k"],
  ["Чойнома", [[823, 5]], "arts", "badiiy-k"],
  ["Бу жуда қизиқ", [[824, 10]], "science", "badiiy-k"],
  ["Ал Мухтасимга якинлашув", [[825, 5]], "world", "badiiy-k"],
  ["Ахлокнинг асосий меъёрлари", [[826, 5]], "science", "badiiy-k"],
  ["Ширин ковунлар мамлакати", [[827, 5]], "kids", "badiiy-k"],
  ["Сунги ук", [[828, 5]], "uzlit", "badiiy-k"],
  ["Алиса мужизалар мамлакатида", [[829, 3]], "kids", "badiiy-k"],
  ["Жониворлар саргузаштлари Узб халк эртаклари", [[831, 2]], "kids", "badiiy-k"],
  ["Агата Кристи \"Ўнта негир боласи\"", [[832, 1]], "world", "badiiy-k"],
  ["Машхур кишилар хаётидан Д.Карнеги", [[833, 1]], "history", "badiiy-k"],
  ["Темур тузуклари узбекистон", [[834, 2]], "history", "badiiy-k"],
  ["Янги таҳрирдаги Ўзбекистон Республикасининг Конституциясининг матни А4 форматдаги рус тилида", [[835, 4]], "society", "siyosiy"],
  ["9781398369795-Cambridge Lower Secondary Computing 8 Student’s Book", [[836, 12]], "cambridge", "cambridge"],
  ["Муаллак минора", [[837, 2], [875, 1]], "uzlit", "badiiy-k"],
  ["Такдирдан кочиб булмас", [[838, 2]], "uzlit", "badiiy-k"],
  ["Гур кизи А.коржонов", [[839, 1]], "uzlit", "badiiy-k"],
  ["Золота эмира", [[841, 4]], "history", "badiiy-k"],
  ["Урта аср Тарихий шахслари", [[842, 3]], "history", "badiiy-k"],
  ["Oxford Bookworms Library Stage 5 Bestseller Pack (8)=24", [[843, 3]], "english", "oxford"],
  ["Cambridge International AS and A level Biology practical Workbook", [[844, 28]], "cambridge", "cambridge"],
  ["Подводньй мир", [[845, 5]], "science", "oquv"],
  ["Муттивой", [[846, 10]], "uzlit", "badiiy-k"],
  ["Борлик ва йуклик 1- 2 китоблар", [[847, 12]], "science", "badiiy-k"],
  ["Абдулхамид Чулпон Қор кўйнидаги лола", [[849, 1]], "uzlit", "badiiy-k"],
  ["Менинг юлдузларим Э.Вохидов", [[851, 2]], "uzlit", "badiiy-k"],
  ["Кухна дунё Одил Ёкубов", [[852, 1]], "uzlit", "badiiy-k"],
  ["Cambridge Checkpiont Lower Secondary Computing 7 Student’s Book Boost eBook 9781398371149", [[853, 26]], "cambridge", "cambridge"],
  ["Узбекистоннинг ёввоийи манзарали усимликлари", [[854, 2]], "science", "oquv"],
  ["Хаёл макбараси", [[855, 4]], "uzlit", "badiiy-k"],
  ["Севги сози", [[856, 5]], "uzlit", "badiiy-k"],
  ["Сохибкирон абадияти 1-2 китоб", [[857, 4]], "history", "badiiy-k"],
  ["Лев Толстой Энг сара асарлари", [[858, 5]], "world", "badiiy-k"],
  ["Лутфулло Жўраев Инглизча-ўзбекча-русча Ўқув луғати", [[859, 5]], "lang", "badiiy-k"],
  ["Оскар Уайлд:Дориан Грейнинг портрети", [[860, 5]], "world", "badiiy-k"],
  ["Весёлке цифры", [[861, 8]], "kids", "badiiy-k"],
  ["Махтумкулинома (О.Ягмур)", [[862, 2]], "world", "badiiy-k"],
  ["Хрестоматия литературных произведения 3", [[863, 3]], "school", "oquv"],
  ["Ёлгон умидлар дашти Т.Малик", [[864, 1]], "uzlit", "badiiy-k"],
  ["Тушда кечган умирлар", [[865, 2]], "uzlit", "badiiy-k"],
  ["Cambridge Checkpoint Science Workbook 7", [[866, 28]], "cambridge", "cambridge"],
  ["Супер физика", [[867, 5]], "science", "oquv"],
  ["Узбек халк; эртаклари Сунбил билан Гулшан", [[868, 1]], "kids", "badiiy-k"],
  ["Олтин калит буратино", [[869, 3]], "kids", "badiiy-k"],
  ["Ўзбекистон Иккинчи жаҳон уруши даврида туркумидаги китоб-албом (лотин)", [[870, 2]], "history", "oquv"],
  ["9781398369320-Cambridge Lower Secondary Computing 7 Student’s Book", [[871, 12]], "cambridge", "cambridge"],
  ["Complete Computer Science for Cambridge IGCSE® & O Level by Alison Page and David Waters", [[872, 56]], "cambridge", "cambridge"],
  ["Cambridge Checkpoint Science Coursebook 8", [[873, 28]], "cambridge", "cambridge"],
  ["Янги Ўзбекистон демократик ўзгаришлар, кенг имкониятлар ва амалий ишлар мамлакатига айланмоқда", [[874, 8]], "society", "siyosiy"],
  ["Тулкивойнинг саргузаштлари", [[876, 1]], "kids", "badiiy-k"],
  ["Буюрмаган бойлик жахон адабиёти", [[878, 1]], "world", "badiiy-k"],
  ["Русские народные сказки 2", [[879, 1]], "kids", "badiiy-k"],
  ["Топталган гулбадан", [[880, 3]], "uzlit", "badiiy-k"],
  ["Cambrige IGCSE level Computer Science Second Edition teacher’s book(2years) 9781398318502", [[881, 2]], "cambridge", "cambridge"],
  ["Шайх Нажмиддин Кубро (3.Исхакова)", [[882, 2]], "religion", "badiiy-k"],
  ["Узбекистон Республикасининг Конституцияси (узбек/кирил)", [[883, 2]], "society", "badiiy-k"],
  ["Кор маликаси", [[884, 6]], "kids", "badiiy-k"],
  ["Набор кодексов (Маъмурий жавобгарлик тўғрисидаги кодекс)", [[885, 1]], "society", "siyosiy"],
  ["9781108790574 Cambridge Lower Secondary Global Perspectives Stage 9 Teacher’s Book", [[886, 4]], "cambridge", "cambridge"],
  ["Шайтонваччанинг найранглари 4", [[887, 2]], "kids", "badiiy-k"],
  ["Ойбек Навоий", [[888, 1]], "uzlit", "badiiy-k"],
  ["Узбекистан в годы второй мировой войны", [[890, 1]], "history", "siyosiy"],
  ["Вольная борьба", [[891, 3]], "arts", "badiiy-k"],
  ["\"Ок тун\"47-жилд(шеълар ва достанлар", [[892, 1]], "world", "badiiy-k"],
  ["\"Хилват ҳиёбонлар\"(лотин) 60-жилд", [[893, 1]], "world", "badiiy-k"],
  ["\"Qobusnoma\"Kaykovus", [[894, 5]], "world", "badiiy-l"],
  ["Элиф Шафақ:Ишққа оид 40 қоида", [[895, 5]], "world", "badiiy-k"],
  ["Шахзода ва гадо", [[896, 5]], "world", "badiiy-k"],
  ["Анна Каренина5-8", [[897, 1]], "world", "badiiy-k"],
  ["Нозикой ва Маймоқ", [[898, 20]], "kids", "badiiy-k"],
  ["Анушшох", [[899, 4]], "uzlit", "badiiy-k"],
  ["Бобурнома", [[900, 5]], "uzlit", "badiiy-k"],
  ["Болалар учун хикоялар", [[901, 8]], "kids", "badiiy-k"],
  ["Жосуслар уйини", [[902, 5]], "world", "badiiy-k"],
  ["Катта умидлар 1-2 китоблар", [[903, 12]], "world", "badiiy-k"],
  ["Болалар учун маколлар Зарчечак", [[904, 1]], "kids", "oquv"],
  ["Сказка для детей Летучий корабль", [[905, 1]], "kids", "badiiy-k"],
  ["Cambridge International AS and A Chemistry practical", [[907, 28]], "cambridge", "cambridge"],
  ["Диққат:Чалғитувчи дунёда муваффақият сирлари", [[908, 4]], "science", "oquv"],
  ["Узбекистон Республикасининг Конституцияси (узбек/лотин)", [[909, 2]], "society", "siyosiy"],
  ["Сулаймон Бокиргоний (Хаким ота) (У.Ембергенов)", [[910, 1]], "religion", "badiiy-k"],
  ["Домино", [[911, 2]], "uzlit", "badiiy-k"],
  ["Иблис салтанатиЗ", [[913, 2]], "uzlit", "badiiy-k"],
  ["8-sinf Adabiyot", [[914, 9]], "school", "mahalliy"],
  ["Болалар учуй тез айтишлар Зарчечак", [[915, 2]], "kids", "oquv"],
  ["Женни Герхард", [[916, 2]], "world", "badiiy-k"],
  ["Дунё Сиёсат Жамият", [[917, 2]], "society", "siyosiy"],
  ["9-sinf Biologiya", [[918, 5]], "school", "mahalliy"],
  ["Cambridge Checkpoint Mathematics Teacher’s Resource 9", [[919, 4]], "cambridge", "cambridge"],
  ["Супер математика", [[920, 9]], "science", "oquv"],
  ["Всё красное", [[921, 4]], "world", "badiiy-k"],
  ["Жим Рон", [[922, 1]], "science", "badiiy-k"],
  ["Мета хикоялар оралаб", [[923, 4]], "uzlit", "badiiy-k"],
  ["Шохчарбог тонги", [[924, 5]], "uzlit", "badiiy-k"],
  ["Болалар учун топишмоклар шерлар За", [[926, 1]], "kids", "oquv"],
  ["Халоват Тохир Малик", [[927, 1]], "uzlit", "badiiy-k"],
  ["Лев Толстой Балдан сунг", [[928, 1]], "world", "badiiy-k"],
  ["Оскард Уайлд", [[929, 5]], "world", "badiiy-k"],
  ["Жорж Оруэлл: Молхона", [[930, 5]], "world", "badiiy-k"],
  ["\"Лочин хакила кушик\"", [[931, 1]], "world", "badiiy-k"],
  ["Cambridge International AS and A level Biology Workbook", [[932, 28]], "cambridge", "cambridge"],
  ["Аламазон ва унинг пиёдалари", [[933, 2]], "kids", "badiiy-k"],
  ["Машраб (тарих ва шахе), Замира Исхокова", [[934, 2]], "history", "badiiy-k"],
  ["Термизийларнинг илмий тафаккури", [[935, 2]], "religion", "badiiy-k"],
  ["Жасур киз", [[936, 2]], "kids", "badiiy-k"],
  ["Ок тепалик уғри", [[937, 1]], "uzlit", "badiiy-k"],
  ["Тузоқ", [[939, 5]], "uzlit", "badiiy-k"],
  ["Амир Темур салтанати", [[941, 3]], "history", "badiiy-k"],
  ["Яхшидан буюклик сари", [[943, 1]], "science", "badiiy-k"],
  ["The Official Cambridge Guide to IELTS Student’s Book with Answers with DVD-ROM", [[944, 28]], "cambridge", "cambridge"],
  ["Паралимпия харакати", [[945, 3]], "arts", "badiiy-k"],
  ["Стивен Р.Кови: Муваффақиятли инсонларнинг 7 кўникмаси", [[946, 5]], "science", "badiiy-k"],
  ["Алкимёгар лотин", [[947, 2]], "world", "badiiy-k"],
  ["Хаёт ва момот", [[948, 4]], "uzlit", "badiiy-k"],
  ["Чоликуши", [[949, 3]], "world", "badiiy-k"],
  ["Алпомиш Халқ оғзаки ижоди", [[950, 1]], "uzlit", "badiiy-k"],
  ["Шум бола", [[951, 3]], "uzlit", "badiiy-k"],
  ["Канфуций", [[952, 5]], "science", "badiiy-k"],
  ["Аросатдаги одамлар", [[953, 8]], "uzlit", "badiiy-k"],
  ["\"Хорланганлар ва хақоратланганлар\"(узбек/лотин)", [[954, 1]], "world", "badiiy-k"],
  ["Эртаклар яхшиликка етаклар Канизак билан подшох", [[955, 1]], "kids", "badiiy-k"],
  ["Уткир зехнлилар китобиЗ", [[956, 2]], "science", "oquv"],
  ["Бу азиз дунё", [[957, 3]], "uzlit", "badiiy-k"],
  ["М.Булгаков “Избранное \"Собачье сердце\" (переиздание)", [[958, 2]], "world", "badiiy-k"],
  ["9781398369825-Cambridge Lower Secondary Computing 9 Student’s Book", [[959, 12]], "cambridge", "cambridge"],
  ["Тафаккур кемаси", [[960, 5]], "uzlit", "badiiy-k"],
  ["Адашганлар", [[961, 2]], "uzlit", "badiiy-k"],
  ["Cambridge AS and A level Physics revision guide", [[962, 28]], "cambridge", "cambridge"],
  ["Чингиз Айтматов Жамила", [[963, 5]], "world", "badiiy-k"],
  ["Tarbiya kitobi", [[964, 5]], "science", "mahalliy"],
  ["\"Ufq\" S.Ahmad", [[965, 5]], "uzlit", "badiiy-l"],
  ["Кушлар дунёсига саёхат", [[966, 1]], "science", "oquv"],
  ["Рамзлар силсиласи (лотин, кайта нашр)", [[967, 1]], "world", "oquv"],
  ["Кичик дурдоналар", [[968, 4]], "kids", "badiiy-k"],
  ["Внеклассное чтение 4", [[969, 5]], "kids", "oquv"],
  ["8-sinf O‘zbekiston davlati va huquq asoslari", [[970, 9]], "school", "mahalliy"],
  ["\"Доктор Живаго\" 55-жилд", [[971, 1]], "world", "badiiy-k"],
  ["Баскетбол", [[972, 3]], "arts", "oquv"],
  ["\"Икки капитан\"63-жилд(узбек/лотин)", [[973, 1]], "world", "badiiy-k"],
  ["Саробга алданганлар кисмати", [[974, 6]], "society", "badiiy-k"],
  ["Ишбилармон кишилар", [[975, 4]], "science", "badiiy-k"],
  ["Тукилаётган япроклар", [[976, 4]], "uzlit", "badiiy-k"],
  ["Бу дунёда улиб булмайди", [[977, 4]], "uzlit", "badiiy-k"],
  ["Болалигим кайтмас бахорим", [[979, 6]], "uzlit", "badiiy-k"],
  ["Спитамен", [[980, 3]], "uzlit", "badiiy-k"],
  ["Ортда колган йул", [[982, 1]], "uzlit", "badiiy-k"],
  ["Янги таҳрирдаги Ўзбекистон Республикасининг Конституциясининг матни А5 форматдаги рус тилида", [[983, 13]], "society", "siyosiy"],
  ["Волейбол мусобака ўтказиш тартиби ва қоидалари", [[984, 3]], "arts", "oquv"],
  ["Гарри Поттер ва Азқабан махбуси", [[985, 2]], "world", "badiiy-k"],
  ["Юмшоқой исмли типратиканча", [[986, 10]], "kids", "badiiy-k"],
  ["Афгон киз", [[987, 1]], "uzlit", "badiiy-k"],
  ["Аёлга касида Сайланма (кайта нашр)", [[988, 2]], "uzlit", "badiiy-k"],
  ["Улисс саргузаштлари", [[989, 1]], "world", "badiiy-k"],
  ["Нияти улуг халкнинг - иши хам улуг, хаёти ёруг ва келажаги", [[990, 3]], "society", "badiiy-k"],
  ["Ака -ука грим эртаклари Уч ип йигирувчи", [[991, 1]], "kids", "badiiy-k"],
  ["Америка фожеаси 2", [[992, 2]], "world", "badiiy-k"],
  ["Стол теннис ўйинига дастлабки ўргатиш усуллари", [[994, 3]], "arts", "oquv"],
  ["Сичкончанинг саргузаштлари", [[995, 5]], "kids", "badiiy-k"],
  ["Тугри суз Ахмад", [[996, 4]], "uzlit", "badiiy-k"],
  ["English-Russian-Uzbek dictionary", [[997, 4]], "lang", "oquv"],
  ["Бола одоби билан азиз", [[998, 1]], "science", "badiiy-k"],
  ["9781108797795 Cambridge International AS & A Level Biology Digital Teacher’s Resource Access Card", [[999, 2]], "cambridge", "cambridge"],
  ["Бобур йулбарс", [[1000, 2]], "uzlit", "badiiy-k"],
  ["Хрестоматия литературных произведения 2", [[1001, 3]], "school", "badiiy-k"],
  ["Cambridge IGCSE® Physics Workbook", [[1002, 28]], "cambridge", "cambridge"],
  ["Узбегим Эркин Вохидов", [[1003, 1]], "uzlit", "badiiy-k"],
  ["8-sinf O‘zbekiston tarixi", [[1005, 9]], "school", "mahalliy"],
  ["Шайтонваччанинг найранглари 3", [[1006, 2]], "kids", "badiiy-k"],
  ["Cambridge Lower Secondary Global Perspectives Stage 8 Learner’s Skills Book", [[1007, 28]], "cambridge", "cambridge"],
  ["Рус адабиёти дурдоналари \"Думбул бойвачча\"17- жилд(узб/лотин).", [[1008, 2]], "world", "badiiy-k"],
  ["Cambridge International AS and A Level Physics, Coursebook", [[1009, 28]], "cambridge", "cambridge"],
  ["\"If qal’asining mahbusi\" Graf Monte Kristo", [[1010, 10]], "world", "badiiy-l"],
  ["Гаройиб такдирлар", [[1011, 2]], "uzlit", "badiiy-k"],
  ["Инглиз тили \"STARTING Engilish\", 2-синф (машк дафтари)", [[1012, 4]], "school", "til"],
  ["Тагоб қишлоқ эртаклари", [[1013, 5]], "kids", "badiiy-k"],
  ["Киз болага тош отманг", [[1014, 4]], "uzlit", "badiiy-k"],
  ["Пагани скрипкаси", [[1015, 7]], "world", "badiiy-k"],
  ["Хумоюн ва Акбар П.Крдиров", [[1016, 1]], "uzlit", "badiiy-k"],
  ["Навоий лирикаси (Абдукодир Хайитметов)", [[1017, 1]], "uzlit", "oquv"],
  ["Анъанавий ғижжак дарслиги QR-код", [[1018, 13]], "arts", "oquv"],
  ["Imom Termiziy брошюра", [[1019, 5]], "religion", "oquv"],
  ["Ўзбек тили меъёрлари (пунктуация) китоби", [[1020, 2]], "lang", "oquv"],
  ["Рус адабиёти дурдоналари \"Чингизхон ва Ботухон\", 94-жилд (лотин)", [[1021, 1]], "world", "badiiy-k"],
  ["Узбекистон тарихи 7 синф №1473624 14.07.2023г", [[1022, 27]], "school", "mahalliy"],
  ["Жадидлар тўплами", [[1023, 1]], "history", "badiiy-k"],
  ["Имом Мотирудий хаёти ва илмий меросига бағишланган плакат", [[1024, 4]], "religion", "oquv"],
  ["Абу Райхон Беруний хаёти ва илмий меросига бағишланган плакат", [[1025, 4]], "history", "oquv"],
  ["Узбек тарих (Дарслик 7- синф)", [[1026, 25]], "school", "mahalliy"],
  ["Максудам Омон Матжон", [[1027, 5]], "uzlit", "badiiy-k"],
  ["Афандининг афандилари(Муҳаббатнинг вазни) А.Обрўев", [[1028, 5]], "uzlit", "badiiy-k"],
  ["Табий фан 6 синф", [[1029, 26]], "school", "mahalliy"],
  ["Абдулла Аъзам Аброрлар хайрати (лотин)", [[1030, 5]], "uzlit", "badiiy-k"],
  ["Анъанавий рубоб дарслиги QR-код", [[1031, 13]], "arts", "oquv"],
  ["Х,амид Гулом сайланма", [[1032, 2]], "uzlit", "badiiy-k"],
  ["Рус адабиёти дурдоналари \"Паганин қисмати\", 99-жилд (лотин)", [[1033, 1]], "world", "badiiy-k"],
  ["Рус адабиёти дурдоналари \"Боғбон\", 83-жилд (лотин)", [[1034, 1]], "world", "badiiy-k"],
  ["\"Манавият.Асосий тушунчалар лугати\"", [[1035, 1]], "lang", "oquv"],
  ["Руский язик 9 синф", [[1036, 26]], "school", "mahalliy"],
  ["Ватан учун яшайлик", [[1037, 5]], "society", "badiiy-k"],
  ["Сузмунчок С. САЙЙИД (лотин)", [[1038, 5]], "uzlit", "badiiy-k"],
  ["Mirzo Ulug‘bek брошюра", [[1039, 5]], "history", "badiiy-l"],
  ["Бобомнинг боглари Зикрилло Неъмат", [[1040, 2]], "uzlit", "badiiy-k"],
  ["Бир жуфт суз Р Мусурмонов", [[1041, 5]], "uzlit", "badiiy-k"],
  ["Yuridik terminlarning ruscha-o‘zbekcha lug‘ati", [[1042, 1]], "lang", "badiiy-l"],
  ["Йулдаман, нурли йулда Б Мажид (лотин)", [[1043, 5]], "uzlit", "badiiy-k"],
  ["Рус адабиёти дурдоналари \"Қирғоқ\", 32-жилд (лотин)", [[1044, 1]], "world", "badiiy-k"],
  ["Давлат тилида иш юритиш (лотин)", [[1045, 5]], "lang", "badiiy-k"],
  ["Сўз чамани ичра наво кўргузиб А.Алимбеков", [[1046, 5]], "uzlit", "badiiy-k"],
  ["Куз сонатаси Мухиддин Омон", [[1047, 5]], "uzlit", "badiiy-k"],
  ["Абдукаххор Ибрагимов замондошлар хотирасида", [[1048, 2]], "history", "badiiy-k"],
  ["Рус адабиёти дурдоналари \"Тунги қуёш\", 84-жилд (лотин)", [[1049, 1]], "world", "badiiy-k"],
  ["Руский язик 7 синф", [[1050, 19]], "school", "mahalliy"],
  ["Газал гизоли Шоира Шаме", [[1051, 5]], "uzlit", "badiiy-k"],
  ["(Капалак кушиги)Шом товуши Шухрат Ориф", [[1052, 5]], "uzlit", "badiiy-k"],
  ["Рус адабиёти дурдоналари \"Уч бақалоқ\", 98-жилд (лотин)", [[1053, 1]], "world", "badiiy-k"],
  ["Садриддин Салим Бухорий сайланма", [[1054, 2]], "uzlit", "badiiy-k"],
  ["Рус адабиёти дурдоналари \"Қафасдаги қуш\", 100-жилд (лотин)", [[1055, 1]], "world", "badiiy-k"],
  ["\"Кутубхонада иш юритиш\" амалий кулланма", [[1056, 1]], "other", "oquv"],
  ["Аксинча Носиржон Жураев", [[1057, 5]], "uzlit", "badiiy-k"],
  ["Рус адабиёти дурдоналари \"Оқ камалак\", 75-жилд (лотин)", [[1058, 1]], "world", "badiiy-k"],
  ["Рус адабиёти дурдоналари \"Мценск уездидан чиққан Макбет хоним\", 72-жилд (лотин)", [[1059, 1]], "world", "badiiy-k"],
  ["Ijtimoiy-siyosiy terminlarning qisqacha lug‘ati", [[1060, 1]], "lang", "oquv"],
  ["Адабиёт 6 синф", [[1061, 26]], "school", "mahalliy"],
  ["Узбекистон Кахрамонлари (Китоб-альбом)", [[1062, 1]], "history", "siyosiy"],
  ["Диёрим Журабек Жахон", [[1063, 5]], "uzlit", "badiiy-k"],
  ["Окибат Рауф Субхон", [[1064, 5]], "uzlit", "badiiy-k"],
  ["Рус адабиёти дурдоналари \"Кечмиш ва ўйлар\", 29-жилд (лотин)", [[1065, 1]], "world", "badiiy-k"],
  ["Рус адабиёти дурдоналари \"Рус ўрмони\", 71-жилд (лотин)", [[1066, 1]], "world", "badiiy-k"],
  ["Жахон-тарихи 10 синф", [[1067, 26]], "school", "mahalliy"],
  ["Абдусаид Кучимов Наср 2", [[1068, 2]], "uzlit", "badiiy-k"],
  ["Рус адабиёти дурдоналари \"Кўрфаз ёғдуси\", 85-жилд (лотин)", [[1069, 1]], "world", "badiiy-k"],
  ["Жахон тарихи 7 синф", [[1070, 26]], "school", "mahalliy"],
  ["Эътироф Абдулла Орипов", [[1071, 5]], "uzlit", "badiiy-k"],
  ["Согинч шивирлари 3. Хужаниёзова", [[1072, 2]], "uzlit", "badiiy-k"],
  ["Рус адабиёти дурдоналари \"Тунги бинафша\", 38-жилд (лотин)", [[1073, 1]], "world", "badiiy-k"],
  ["Анъанавий най дарслиги QR-код", [[1074, 13]], "arts", "badiiy-k"],
  ["Адиблар хиёбони албом", [[1075, 2]], "uzlit", "badiiy-k"],
  ["Рус адабиёти дурдоналари \"Денгиз эгизим менинг\", 78-жилд (лотин)", [[1076, 1]], "world", "badiiy-k"],
  ["Руский язик 10 синф", [[1077, 26]], "school", "mahalliy"],
  ["Рус адабиёти дурдоналари \"Мухтор вазирнинг улими\", 90-жилд (лотин)", [[1078, 1]], "world", "badiiy-k"],
  ["География (Дарслик 7- синф)", [[1079, 26]], "school", "mahalliy"],
  ["Рус адабиёти дурдоналари \"Ухлар эди олтин булутча\", 87-жилд (лотин)", [[1080, 1]], "world", "badiiy-k"],
  ["Перекасающиеся параллели Н Илин", [[1081, 5]], "world", "badiiy-k"],
  ["Рус адабиёти дурдоналари \"Булбул чамани\", 61-жилд (лотин)", [[1082, 1]], "world", "badiiy-k"],
  ["Рус адабиёти дурдоналари \"Фома Гордеев\", 35-жилд (лотин)", [[1083, 1]], "world", "badiiy-k"],
  ["Чингиз Айтматов сайланма", [[1084, 2]], "world", "badiiy-k"],
  ["Олов сузлар инглизча", [[1085, 5]], "lang", "oquv"],
  ["Шалола туплам", [[1086, 5]], "uzlit", "badiiy-k"],
  ["Турналар охи (Армон) Т Тиллаев", [[1087, 5]], "uzlit", "badiiy-k"],
  ["Рус адабиёти дурдоналари \"Волоколамск йўлида\", 69-жилд (лотин)", [[1088, 1]], "world", "badiiy-k"],
  ["Рус адабиёти дурдоналари \"Москва афсонаси\", 82-жилд (лотин)", [[1089, 1]], "world", "badiiy-k"],
  ["Рус адабиёти дурдоналари \"Телба\", 21-жилд (лотин)", [[1090, 1]], "world", "badiiy-k"],
  ["Imom Moturudiy брошюра", [[1091, 5]], "religion", "oquv"],
  ["Руский язик 5 синф", [[1092, 12]], "school", "mahalliy"],
  ["Harbiy atamalarning izohli lug‘ati kitobi", [[1093, 1]], "lang", "oquv"],
  ["Рус адабиёти дурдоналари \"Тиниқ кўллар\", 88-жилд (лотин)", [[1094, 1]], "world", "badiiy-k"],
  ["Рус адабиёти дурдоналари \"Соҳилдаги уй\", 77-жилд (лотин)", [[1095, 1]], "world", "badiiy-k"],
  ["Рус адабиёти дурдоналари \"Оқ ва қора\", 37-жилд (узбек/лотин)", [[1096, 1]], "world", "badiiy-k"],
  ["Матёкуб Кушжонов сайланма", [[1097, 2]], "uzlit", "badiiy-k"],
  ["Рус адабиёти дурдоналари \"Нима қилмоқ керак?\", 27-жилд (лотин)", [[1098, 1]], "world", "badiiy-k"],
  ["Рус адабиёти дурдоналари \"Саркаш дарё\", 92-жилд (лотин)", [[1099, 1]], "world", "badiiy-k"],
  ["Инглиз-тили 6 синф", [[1100, 26]], "school", "mahalliy"],
  ["Тасвирий санъат 6 синф", [[1101, 26]], "school", "mahalliy"],
  ["Яхшидир аччиц хакикат Г. Умарова", [[1102, 2]], "uzlit", "badiiy-k"],
  ["Bank moliya terminlari", [[1103, 1]], "lang", "oquv"],
  ["Рус адабиёти дурдоналари \"Дерсу узала\", \"Менинг аксим йўқ сурат\", 68-жилд (лотин)", [[1104, 1]], "world", "badiiy-k"],
  ["Абу Али Ибн Сино хаёти ва илмий меросига бағишланган плакат", [[1105, 4]], "history", "oquv"],
  ["Мухаббатга кум дилни Фарогат Худойкулова", [[1106, 5]], "uzlit", "badiiy-k"],
  ["Рус адабиёти дурдоналари \"Севги садоси\", 40-жилд (лотин)", [[1107, 1]], "world", "badiiy-k"],
  ["Рус адабиёти дурдоналари \"Баҳорнинг ўн етти лаҳзаси\", \"Арбат болалари\", 49-жилд (лотин)", [[1108, 1]], "world", "badiiy-k"],
  ["Анъанавий дутор дарслиги QR-код", [[1109, 13]], "arts", "oquv"],
  ["Рус тили (Дарслик 8- синф)", [[1110, 26]], "school", "mahalliy"],
  ["Рус адабиёти дурдоналари \"Улуғ Пётр\", 41-жилд (лотин)", [[1111, 1]], "world", "badiiy-k"],
  ["Ўзбекистон жой номлари", [[1112, 1]], "lang", "oquv"],
  ["\"Ўзбекистон Иккинчи жаҳон уруши даврида\" китоб лотин алифбосида", [[1113, 2]], "history", "siyosiy"],
  ["Рус тили (Дарслик 7- синф)", [[1114, 7]], "school", "mahalliy"],
  ["Уткир Хошимов сайланма", [[1115, 2]], "uzlit", "badiiy-k"],
  ["Она тилим -мангу маконим", [[1116, 1]], "lang", "badiiy-k"],
  ["Имом Бухорий хаёти ва илмий меросига бағишланган плакат", [[1117, 4]], "religion", "oquv"],
  ["Алп Жамол сайланма", [[1118, 2]], "uzlit", "badiiy-k"],
  ["Alisher Navoiy брошюра", [[1119, 5]], "history", "badiiy-l"],
  ["Мангу кушик Мирпулат Мирзо", [[1120, 5]], "uzlit", "badiiy-k"],
  ["Одамлардан тинглаб хикоя X. Султонов (лотин)", [[1121, 5]], "uzlit", "badiiy-k"],
  ["Ahmad Farg‘oniy брошюра", [[1122, 5]], "history", "badiiy-l"],
  ["Уйгон, миллат Абдулла Авлоний", [[1123, 5]], "uzlit", "badiiy-k"],
  ["Мухаббат нишони Бобур", [[1124, 5]], "uzlit", "badiiy-k"],
  ["Шамол йули Жумагул Сувонова", [[1125, 5]], "uzlit", "badiiy-k"],
  ["Ёнарди кунглим Шукур Курбон", [[1126, 5]], "uzlit", "badiiy-k"],
  ["Рус адабиёти дурдоналари \"12 стул\", \"Олтин бузоқ\", 48-жилд (лотин)", [[1127, 1]], "world", "badiiy-k"],
  ["Рус адабиёти дурдоналари \"Ҳаёт ва қисмат\" 95-жилд (лотин)", [[1128, 1]], "world", "badiiy-k"],
  ["Мирзо Улуғбек хаёти ва илмий меросига бағишланган плакат", [[1129, 4]], "history", "oquv"],
  ["Тасвирий санъат 7 синф", [[1130, 26]], "school", "mahalliy"],
  ["Эркин Аъзам танланган асарлар 4 том", [[1131, 2]], "uzlit", "badiiy-k"],
  ["O‘zbek tili meyorlari (punktuatsiya) kitobi", [[1132, 1]], "lang", "oquv"],
  ["Abu Ali Ibn Sino брошюра", [[1133, 5]], "history", "oquv"],
  ["Руский язик 11 синф", [[1134, 26]], "school", "mahalliy"],
  ["\"Юрт гамхури керак менга\" Бердах", [[1135, 5]], "uzlit", "badiiy-k"],
  ["Рус адабиёти дурдоналари Ит юрак\", 52-жилд (лотин)", [[1136, 1]], "world", "badiiy-k"],
  ["Bahovuddin Naqshband брошюра", [[1137, 5]], "religion", "oquv"],
  ["Рус адабиёти дурдоналари \"Оқ бим қорақулоқ\", 89-жилд (лотин)", [[1138, 1]], "world", "badiiy-k"],
  ["\"Ижод боғидан гулдаста\" шеърлар тўплами", [[1139, 2]], "uzlit", "badiiy-k"],
  ["Она-тили 6 синф", [[1140, 26]], "school", "mahalliy"],
  ["Баховуддин Нақшбанд хаёти ва илмий меросига бағишланган плакат", [[1141, 4]], "religion", "oquv"],
  ["Jadidlar(har to‘plamda 8 dona)", [[1142, 5]], "history", "badiiy-l"],
  ["Ветер моего края Николай Илин цаттик", [[1143, 5]], "world", "badiiy-k"],
  ["Куксимдаги нур Г. Матёкубова", [[1144, 5]], "uzlit", "badiiy-k"],
  ["Рус адабиёти дурдоналари \"Уста ва Маргарита\", 51-жилд (узбек/лотин)", [[1145, 1]], "world", "badiiy-k"],
  ["Келажакка бошлайди ишонч", [[1146, 5]], "society", "badiiy-k"],
  ["Омонат ва матонат Кулман Очил", [[1147, 5]], "uzlit", "badiiy-k"],
  ["Имом Термизий хаёти ва илмий меросига бағишланган плакат", [[1148, 4]], "religion", "badiiy-k"],
  ["Рус тили (Дарслик 5- синф)", [[1149, 14]], "school", "mahalliy"],
  ["Бобосуз изидан Э. Шукуров", [[1150, 5]], "uzlit", "badiiy-k"],
  ["Ахмад Фарғоний хаёти ва илмий меросига бағишланган плакат", [[1151, 4]], "history", "badiiy-k"],
  ["Марокли фасллар, эъзозли мусоҳиблар.Хамидулла Акбаров", [[1152, 5]], "uzlit", "badiiy-k"],
  ["Рус адабиёти дурдоналари \"Лев Толстой\", 93-жилд (лотин)", [[1153, 1]], "world", "badiiy-k"],
  ["Она тили 7 синф", [[1154, 26]], "school", "mahalliy"],
  ["Юраётган йуллар Турсун Али", [[1155, 5]], "uzlit", "badiiy-k"],
  ["Рус адабиёти дурдоналари \"Москва ва москваликлар\", 11-жилд (лотин)", [[1156, 1]], "world", "badiiy-k"],
  ["Руский язик 6 синф", [[1157, 26]], "school", "mahalliy"],
  ["Олим Отахон сайланма", [[1158, 2]], "uzlit", "badiiy-k"],
  ["Рус адабиёти дурдоналари \"Привалов миллионлари\", 64-жилд (лотин)", [[1159, 1]], "world", "badiiy-k"],
  ["Саъдулла Хаким танланган асарлар", [[1160, 2]], "uzlit", "badiiy-k"],
  ["Рус адабиёти дурдоналари \"Қотил маросимига марҳамат\", 73-жилд (лотин)", [[1161, 1]], "world", "badiiy-k"],
  ["Рус адабиёти дурдоналари \"Иван Денисовичнинг бир куни\", 57-жилд (лотин)", [[1162, 1]], "world", "badiiy-k"],
  ["Рус адабиёти дурдоналари \"Сенинг исминг\", 74-жилд (лотин)", [[1163, 1]], "world", "badiiy-k"],
  ["\"2017-2021 йиллар учун Ўзбекистон Республикаси Илф-фан ва инновациялар бўйича миллий маъруза китоби\"", [[1164, 1]], "society", "siyosiy"],
  ["Девон Тухтамиш Тухтаев", [[1165, 5]], "uzlit", "badiiy-k"],
  ["Узбекистоним Абдулла Орипов", [[1166, 2]], "uzlit", "badiiy-k"],
  ["Тебя люблю я, жизнь Алишер Навоий", [[1167, 5]], "uzlit", "badiiy-k"],
  ["Рус адабиёти дурдоналари \"Бу менинг қўшиғим, сиз куйлаётган...\", \"Асов отлар\" 79-жилд (лотин)", [[1168, 1]], "world", "badiiy-k"],
  ["Abu Rayhon Beruniy брошюра", [[1169, 5]], "history", "oquv"],
  ["Янги Ўзбекистон меъмори", [[1170, 2]], "society", "siyosiy"],
  ["Тонг тушлари Фахриддин Хайит", [[1171, 5]], "uzlit", "badiiy-k"],
  ["Озод Шарофуддинов сайланма", [[1172, 2]], "uzlit", "badiiy-k"],
  ["Шароф Бошбеков танланган асарлар", [[1173, 2]], "uzlit", "badiiy-k"],
  ["Анъанавий танбур QR-код", [[1174, 13]], "arts", "oquv"],
  ["Imom Buxoriy брошюра", [[1175, 5]], "religion", "oquv"],
  ["\"Анъанавий дойра дарслиги QR-код \"", [[1176, 13]], "arts", "oquv"],
  ["Рус адабиёти дурдоналари \"Шарафли умр\", 81-жилд (лотин)", [[1177, 1]], "world", "badiiy-k"],
  ["Ижтимоий-сиёсий терминлар қисқача изоҳли луғати", [[1178, 2]], "lang", "oquv"],
  ["Муҳаммад Хоразмий хаёти ва илмий меросига бағишланган плакат", [[1179, 4]], "history", "oquv"],
  ["Мулку миллатга эмин улга агар огохлар", [[1180, 5]], "society", "badiiy-k"],
  ["Рус адабиёти дурдоналари \"Жиноят ва жазо\", 20-жилд (лотин)", [[1181, 1]], "world", "badiiy-k"],
  ["Рус адабиёти дурдоналари \"Омон бўлсанг унутма\" 97-жилд (лотин)", [[1182, 1]], "world", "badiiy-k"],
  ["Рус адабиёти дурдоналари \"Ўрмонлар орасида\", 76-жилд (лотин)", [[1183, 1]], "world", "badiiy-k"],
  ["Рус адабиёти дурдоналари \"Пряслинлар\" 80-жилд (лотин)", [[1184, 1]], "world", "badiiy-k"],
  ["Янги Ўзбекистон (лотин)", [[1185, 2]], "society", "siyosiy"],
  ["Абдулла Шер сайланма", [[1186, 2]], "uzlit", "badiiy-k"],
  ["So‘z hiyoboni kitobi", [[1187, 1]], "lang", "badiiy-l"],
  ["Milliy o‘zlik va mustaqil davlatchilik timsoli", [[1188, 1]], "society", "siyosiy"],
  ["Рус адабиёти дурдоналари \"Хаёл чечаклари\", 96-жилд (узбек/лотин)", [[1189, 1]], "world", "badiiy-k"],
  ["Рус адабиёти дурдоналари \"Петербургдан Москвага саёҳат\", 30-жилд (лотин)", [[1190, 1]], "world", "badiiy-k"],
  ["Muhammad Xorazmiy брошюра", [[1191, 5]], "history", "oquv"],
  ["Рус адабиёти дурдоналари \"Кўришмаймиз энди сен билан\", 66-жилд (лотин)", [[1192, 1]], "world", "badiiy-k"],
  ["Элдошларим, Дилдошларим С. Саййид", [[1193, 2]], "uzlit", "badiiy-k"],
  ["Эркин Аъзам танланган асарлар 3 том", [[1194, 2]], "uzlit", "badiiy-k"],
  ["Куртакда дарахтни курмок Вафо Файзулла", [[1195, 5]], "uzlit", "badiiy-k"],
  ["Алишер Навоий хаёти ва илмий меросига бағишланган плакат", [[1196, 4]], "history", "badiiy-k"],
  ["Солнома \"Ўзбекистон Республикаси Президенти Ш.М.Мирзиёев фаолияти хроникаси\" ўзбек лотин", [[1197, 1]], "society", "siyosiy"],
  ["Рус адабиёти дурдоналари \"Иблислар\", 23-жилд (лотин)", [[1198, 1]], "world", "badiiy-k"],
  ["Узим хар жойдаман, кунглим сандадур", [[1199, 5]], "uzlit", "badiiy-k"],
  ["Халима Худойбердиева сайланма", [[1200, 2]], "uzlit", "badiiy-k"],
  ["Умр дафтари Гофур Гулом", [[1201, 5]], "uzlit", "badiiy-k"],
  ["Turkman mumtoz she’riyati antologiyasi", [[1202, 1]], "world", "oquv"],
  ["Ijod bog‘idan guldasta 6-son", [[1203, 2]], "uzlit", "badiiy-l"],
  ["Ijod bog‘idan guldasta", [[1204, 2]], "uzlit", "badiiy-l"],
  ["Xoja Ahmad Yassaviy, Sulaymon Boqirg‘oniy", [[1205, 1]], "uzlit", "badiiy-l"],
  ["Ogahiy", [[1206, 1]], "uzlit", "badiiy-l"],
  ["Xolida Adib Adivar, Said Foyiq Abasiyoniq", [[1207, 1]], "world", "badiiy-l"],
  ["Turk zamonaviy she’riyati antologiyasi", [[1208, 1]], "world", "oquv"],
  ["Mar Boyjiyev, Murza G‘aparov", [[1209, 1]], "world", "badiiy-l"],
  ["Anvar Olimjonov", [[1210, 1]], "uzlit", "badiiy-l"],
  ["Halima Xudoyberdiyeva", [[1211, 1]], "uzlit", "badiiy-l"],
  ["Qirg‘iz zamonaviy nasri antologiyasi", [[1212, 1]], "world", "oquv"],
  ["Hamid Olimjon Zulfiya", [[1213, 1]], "uzlit", "badiiy-l"],
  ["Qoraqalpoq zamonaviy nasri antologiyasi", [[1214, 1]], "uzlit", "oquv"],
  ["Oybek", [[1215, 1]], "uzlit", "badiiy-l"],
  ["Qozoq zamonaviy she’riyati antologiyasi", [[1216, 1]], "world", "oquv"],
  ["Husayn Jovid", [[1217, 1]], "world", "badiiy-l"],
  ["Mashrab, So‘fi Olloyor", [[1218, 1]], "uzlit", "badiiy-l"],
  ["Mahmud Koshg‘ariy", [[1219, 1], [1269, 1]], "uzlit", "badiiy-l"],
  ["Anar", [[1220, 1]], "world", "badiiy-l"],
  ["Abay, Jambul", [[1221, 1]], "world", "badiiy-l"],
  ["G‘ofur G‘ulom", [[1222, 1]], "uzlit", "badiiy-l"],
  ["Sarchashma", [[1223, 1]], "uzlit", "badiiy-l"],
  ["Yavuz Bahodiro‘g‘li", [[1224, 1]], "world", "badiiy-l"],
  ["Kunxo‘ja, Ajiniyoz, Berdaq", [[1225, 1]], "uzlit", "badiiy-l"],
  ["Davlatmammad Ozodiy", [[1226, 1]], "world", "badiiy-l"],
  ["Azim chinorlar", [[1227, 1]], "uzlit", "badiiy-l"],
  ["Jaloliddin Rumiy, Yunus Emra, Ahmadiy", [[1228, 1]], "world", "badiiy-l"],
  ["Jo‘shqin daryolar", [[1229, 1]], "uzlit", "badiiy-l"],
  ["To‘lepbergen Qaipbergenov", [[1230, 1]], "uzlit", "badiiy-l"],
  ["Ozarbayjon zamonaviy nasri antologiyasi", [[1231, 1]], "world", "oquv"],
  ["Yusuf Xos Hojib Ahmad Yugnakiy", [[1232, 1]], "uzlit", "badiiy-l"],
  ["Saidazim Shirvoniy, Mirzo Aliakbar Sobir, Muhammad Hodiy", [[1233, 1]], "world", "badiiy-l"],
  ["Berdi Kerboboyev, Qayum Tangriquliyev, Oraz Yag‘mur", [[1234, 1]], "world", "badiiy-l"],
  ["Sobir Rustamxonli, Ramiz Ravshan", [[1235, 1]], "world", "badiiy-l"],
  ["Xidir Deryayev", [[1236, 1]], "world", "badiiy-l"],
  ["Nizomiy Ganjaviy", [[1237, 1]], "world", "badiiy-l"],
  ["Yashar Kamol", [[1238, 1]], "world", "badiiy-l"],
  ["Muxtor Avezov", [[1239, 1]], "world", "badiiy-l"],
  ["Maxtumquli", [[1240, 1]], "world", "badiiy-l"],
  ["Odil Yoqubov", [[1241, 1]], "uzlit", "badiiy-l"],
  ["Omon Matjon", [[1242, 1]], "uzlit", "badiiy-l"],
  ["Husayn Nihol Otsiz", [[1243, 1]], "world", "badiiy-l"],
  ["Asqad Muxtor", [[1244, 1]], "uzlit", "badiiy-l"],
  ["Venger adabiyoti namunalari", [[1245, 1]], "world", "badiiy-l"],
  ["Qoraqalpoq zamonaviy she’riyati antologiyasi", [[1246, 1]], "uzlit", "oquv"],
  ["G‘abit Musrepov, Abish Kekilboyev", [[1247, 1]], "world", "badiiy-l"],
  ["Mullanafas", [[1248, 1]], "world", "badiiy-l"],
  ["Tugalboy Sidiqbekov", [[1249, 1]], "world", "badiiy-l"],
  ["Turkman zamonaviy adabiyoti antologiyasi", [[1250, 1]], "world", "oquv"],
  ["Abdulla Qahhor, Mirkarim Osim, Said Ahmad", [[1251, 1]], "uzlit", "badiiy-l"],
  ["Maqsud Shayxzoda", [[1252, 1]], "uzlit", "badiiy-l"],
  ["Nomiq Kamol, Tavfiq Fikrat, Nozim Hikmat", [[1253, 1]], "world", "badiiy-l"],
  ["Baxtiyor Vahobzoda, Xalil Rizo", [[1254, 1]], "world", "badiiy-l"],
  ["O‘zbek zamonaviy she’riyati antologiyasi", [[1255, 1]], "uzlit", "oquv"],
  ["Aziz Nesin", [[1256, 1]], "world", "badiiy-l"],
  ["Nurmuhammad Andalib, Mo‘llamurod Xorazmiy", [[1257, 1]], "world", "badiiy-l"],
  ["Abdulla Qodiriy", [[1258, 1]], "uzlit", "badiiy-l"],
  ["Tariq Bug‘ra", [[1259, 1]], "world", "badiiy-l"],
  ["Zahiriddin Muhammad Bobur", [[1260, 1]], "uzlit", "badiiy-l"],
  ["Ibroyim Yusupov", [[1261, 1]], "uzlit", "badiiy-l"],
  ["Chingiz Aytmatov", [[1262, 1]], "world", "badiiy-l"],
  ["Shukur Xolmirzayev", [[1263, 1]], "uzlit", "badiiy-l"],
  ["Ижод богидан гулдаста", [[1264, 2]], "uzlit", "badiiy-k"],
  ["Usmon Nosir", [[1265, 1]], "uzlit", "badiiy-l"],
  ["So‘nmaydigan sadolar", [[1266, 1]], "uzlit", "badiiy-l"],
  ["Qozoq zamonaviy nasri antologiyasi", [[1267, 1]], "world", "oquv"],
  ["Rashod Nuri Guntekin", [[1268, 1]], "world", "badiiy-l"],
  ["Oltin avlod vakillari", [[1270, 1]], "uzlit", "badiiy-l"],
  ["Umar Sayfiddin, Sabohiddin Ali", [[1271, 1]], "world", "badiiy-l"],
  ["Jalil Mammadqulizoda, Yusuf Vazir Chamanzaminli", [[1272, 1]], "world", "badiiy-l"],
  ["Ahmad Gunbay Yulduz, Ahmad Lutfi Qozonchi", [[1273, 1]], "world", "badiiy-l"],
  ["Yusuf Samado‘g‘li", [[1274, 1]], "world", "badiiy-l"],
  ["Qirg‘iz zamonaviy she’riyati antologiyasi", [[1275, 1]], "world", "oquv"],
  ["Nosiruddin Burhonuddin Rabg‘uziy", [[1276, 1]], "uzlit", "badiiy-l"],
  ["Muqimiy, Furqat, Hamza", [[1277, 1]], "uzlit", "badiiy-l"],
  ["O‘zbek mumtoz she’riyati antologiyasi", [[1278, 1]], "uzlit", "oquv"],
  ["Mirtemir", [[1279, 1]], "uzlit", "badiiy-l"],
  ["Uvaysiy, Nodira", [[1280, 1]], "uzlit", "badiiy-l"],
  ["O‘ljas Sulaymonov", [[1281, 1]], "world", "badiiy-l"],
  ["Samad Vurg‘un", [[1282, 1]], "world", "badiiy-l"],
  ["Abdulla Oripov", [[1283, 1]], "uzlit", "badiiy-l"],
  ["Erkin Vohidov", [[1284, 1]], "uzlit", "badiiy-l"],
  ["Rauf Parfi, Shavkat Rahmon", [[1285, 1]], "uzlit", "badiiy-l"],
  ["Yangi zamon jarchilari", [[1286, 1]], "uzlit", "siyosiy"],
  ["Otajon Tog‘on", [[1287, 1]], "world", "badiiy-l"],
  ["O‘tkir Hoshimov, Tog‘ay Murod", [[1288, 1]], "uzlit", "badiiy-l"],
  ["Sazoyi Qoraqo‘ch, Jo‘shqin Qorabulut, Ali Oqbosh", [[1289, 1]], "world", "badiiy-l"],
  ["Zamonidan o‘zganlar", [[1290, 1]], "uzlit", "badiiy-l"],
  ["Mirza Ibrohimov", [[1291, 1]], "world", "badiiy-l"],
  ["Qosim Sulaymonov, To‘lan Jo‘ldo‘shev", [[1292, 1]], "world", "badiiy-l"],
  ["Muhammad Said O‘rdubodiy", [[1293, 1]], "world", "badiiy-l"],
  ["O‘rxon Kamol, Suot Darvish", [[1294, 1]], "world", "badiiy-l"],
  ["Mehmet O‘nder, Xayriddin Ivgin, Dundar Alp", [[1295, 1]], "world", "badiiy-l"],
  ["Primqul Qodirov", [[1296, 1]], "uzlit", "badiiy-l"],
  ["Muhammad Fuzuliy", [[1297, 1]], "world", "badiiy-l"],
  ["Cho‘lpon", [[1298, 1]], "uzlit", "badiiy-l"],
  ["Alisher Navoiy", [[1299, 1]], "uzlit", "badiiy-l"],
  ["To‘lagan Qosimbekov", [[1300, 1]], "world", "badiiy-l"],
  ["Sobit Muqonov, Qalmaqon Abduqodirov", [[1301, 1]], "world", "badiiy-l"],
  ["Turk zamonaviy nasri antologiyasi", [[1302, 1]], "world", "oquv"],
  ["Ozarbayjon zamonaviy she’riyati antologiyasi", [[1303, 1]], "world", "oquv"],
  ["O‘zbek zamonaviy nasri antologiyasi", [[1304, 1]], "uzlit", "oquv"],
  ["Davlat boshqaruvi to‘g‘risida, 2-qism (Si Zinpin)", [[1305, 1]], "society", "siyosiy"],
  ["Davlat boshqaruvi to‘g‘risida, 1-qism (Si Zinpin)", [[1306, 1]], "society", "siyosiy"],
  ["O‘zbek Adabiyoti xazinasidan 4-jild Yusuf Xos Xojib Ahmad Yugnakiy", [[1307, 1]], "uzlit", "badiiy-l"],
  ["O‘zbek Adabiyoti xazinasidan 5-jild Mahmud Koshg‘ariy", [[1308, 1]], "uzlit", "badiiy-l"],
  ["O‘zbek Adabiyoti xazinasidan 6-jild Ahmad Yassaviy Sulaymon Boqirg‘oriy", [[1309, 1]], "uzlit", "badiiy-l"],
  ["O‘zbek Adabiyoti xazinasidan 8-jild Nasiruddin Burhonuddin Rabg‘uziy", [[1310, 1]], "uzlit", "badiiy-l"],
  ["O‘zbek Adabiyoti xazinasidan 12-jild Sakkokiy Atoyi", [[1311, 1]], "uzlit", "badiiy-l"],
  ["O‘zbek Adabiyoti xazinasidan 13-jild Lutfiy Gadoiy", [[1312, 1]], "uzlit", "badiiy-l"],
  ["O‘zbek Adabiyoti xazinasidan 15-jild Hofiz Xorazmiy", [[1313, 1]], "uzlit", "badiiy-l"],
  ["O‘zbek Adabiyoti xazinasidan 21-jild Alisher Navoiy", [[1314, 1]], "uzlit", "badiiy-l"],
  ["O‘zbek Adabiyoti xazinasidan 22-jild Alisher Navoiy", [[1315, 1]], "uzlit", "badiiy-l"],
  ["O‘zbek Adabiyoti xazinasidan 24-jild Alisher Navoiy", [[1316, 1]], "uzlit", "badiiy-l"],
  ["O‘zbek Adabiyoti xazinasidan 37-jild Shermuhammad Munis", [[1317, 1]], "uzlit", "badiiy-l"],
  ["O‘zbek Adabiyoti xazinasidan 39-jild Muhammadrizo Ogahiy", [[1318, 1]], "uzlit", "badiiy-l"],
  ["Jadidlar faoliyatida alifbo va imlo masalalari", [[1319, 1]], "lang", "oquv"],
  ["Ish yuritish terminlarining qisqacha izohli lug‘ati", [[1320, 1]], "lang", "siyosiy"],
  ["Xalqaro terminelementlarining qisqacha izohli-illyustrativ lug‘ati ( Lotin)", [[1321, 1]], "lang", "oquv"],
  ["Узбек тили синонимлари лугати", [[1322, 1]], "lang", "oquv"],
  ["Бир булсак ягона халкмиз, бирлашсак - Ватанмиз ( кирилл алифбосида)", [[1323, 1]], "society", "siyosiy"],
  ["ABC MURDERS_AGATHA CHRISTIE PB", [[1324, 1]], "english", "badiiy-l"],
  ["AFTER FUNERAL_AGATHA CHRIST PB", [[1325, 1]], "english", "badiiy-l"],
  ["BODY IN THE LIB", [[1326, 1]], "english", "badiiy-l"],
  ["CHRISTIE READER - PADDINGTON", [[1327, 1]], "english", "badiiy-l"],
  ["CHRISTIE READERS - APPOINTMENT", [[1328, 1]], "english", "badiiy-l"],
  ["CHRISTIE READERS - CAT AMONG", [[1329, 1]], "english", "badiiy-l"],
  ["CHRISTIE READERS - MIRRORS", [[1330, 1]], "english", "badiiy-l"],
  ["CHRISTIE READERS - PERIL AT", [[1331, 1]], "english", "badiiy-l"],
  ["CHRISTIE READERS - SPARKLING", [[1332, 1]], "english", "badiiy-l"],
  ["CHRISTIE READERS - DESTINATION", [[1333, 1]], "english", "badiiy-l"],
  ["EVIL UNDER SUN_AGATHA CHRIS PB", [[1334, 1]], "english", "badiiy-l"],
  ["MAN IN BROWN SUIT_AGATHA CH PB", [[1335, 1]], "english", "badiiy-l"],
  ["MIRROR CRACKD_AGATHA CHRIST", [[1336, 1]], "english", "badiiy-l"],
  ["MOVING FINGER_AGATHA CHRIST PB", [[1337, 1]], "english", "badiiy-l"],
  ["MURDER IS ANNOUNC_AGATHA CH PB", [[1338, 1]], "english", "badiiy-l"],
  ["MURDER OF ROGER_AGATHA CHRI PB", [[1339, 1]], "english", "badiiy-l"],
  ["THEN THERE", [[1340, 1]], "english", "badiiy-l"],
  ["THEY CAME TO BAGHDAD ELT R PB", [[1341, 1]], "english", "badiiy-l"],
  ["WHY DIDNT THEY_AGATHA CHRIS PB", [[1342, 1]], "english", "badiiy-l"],
  ["WITNESS FOR THE", [[1343, 1]], "english", "badiiy-l"],
  ["POIROT_BLACK COFFEE_ PB", [[1344, 1]], "english", "badiiy-l"],
  ["POIROT_HERCULE", [[1345, 1]], "english", "badiiy-l"],
  ["POIROT DEATH ON NILE PB", [[1346, 1]], "english", "badiiy-l"],
  ["POIROT_MYSTERY OF THE BLUE_PB", [[1347, 1]], "english", "badiiy-l"],
  ["POIROT_HALLOWEEN PARTY_ PB", [[1348, 1]], "english", "badiiy-l"],
  ["POIROT_MURDER ON ORIENT_PB", [[1349, 1]], "english", "badiiy-l"],
  ["POIROT_MURDER IN MESOPOTAMIA_", [[1350, 1]], "english", "badiiy-l"],
  ["POIROT_BIG FOUR_ PB", [[1351, 1]], "english", "badiiy-l"],
  ["POIROT_CARDS ON TABLE_ PB", [[1352, 1]], "english", "badiiy-l"],
  ["POIROT_EVIL UNDER SUN_PB", [[1353, 1]], "english", "badiiy-l"],
  ["POIROT_PERIL AT END HOUSE PB", [[1354, 1]], "english", "badiiy-l"],
  ["POIROT_MURDER OF ROGER ACKRO", [[1355, 1]], "english", "badiiy-l"],
  ["POIROT_SAD CYPRESS PB", [[1356, 1]], "english", "badiiy-l"],
  ["POIROT_THREE ACT TRAGEDY_ PB", [[1357, 1]], "english", "badiiy-l"],
  ["POIROT_MURDER ON LINKS_ PB", [[1358, 1]], "english", "badiiy-l"],
  ["POIROT_DUMB WITNESS PB", [[1359, 1]], "english", "badiiy-l"],
  ["POIROT_APPOINTMENT WITH_ PB", [[1360, 1]], "english", "badiiy-l"],
  ["POIROT_ABC MURDERS_PB", [[1361, 1]], "english", "badiiy-l"],
  ["POIROT_AFTER FUNERAL PB", [[1362, 1]], "english", "badiiy-l"],
  ["PEAR Theseus and the Minotaur Bk/MP3 (1)", [[1363, 1]], "english", "elektron"],
  ["PEGR Ali and his Camera Bk/CD (1)", [[1364, 1]], "english", "elektron"],
  ["PEGR Battle of Newton Road Bk/CD (1)", [[1365, 1]], "english", "elektron"],
  ["PEGR Daniel Radcliffe Bk/CD (1)", [[1366, 1]], "english", "elektron"],
  ["PEGR Girl Meets Boy Bk/CD (1)", [[1367, 1]], "english", "elektron"],
  ["PEGR Five Famous Fairy Tales Bk/MP3 CD (2)", [[1368, 1]], "english", "elektron"],
  ["PEGR Five Plays for Today Bk/MP3 CD (2", [[1369, 1]], "english", "elektron"],
  ["PEGR Extreme Sports Bk/MP3 CD (2)", [[1370, 1]], "english", "elektron"],
  ["PEGR Mr Bean in Town Bk/MP3 CD (2)", [[1371, 1]], "english", "elektron"],
  ["PEGR Gandhi Bk/MP3 CD (2)", [[1372, 1]], "english", "elektron"],
  ["PEGR Black Beauty Bk/MP3 CD (2)", [[1373, 1]], "english", "elektron"],
  ["PEGR Barack Obama Bk/MP3 CD (2)", [[1374, 1]], "english", "elektron"],
  ["PEGR Audrey Hepburn Bk/MP3 CD (2)", [[1375, 1]], "english", "elektron"],
  ["PEGR Alice in Wonderland Bk/MP3 CD (2)", [[1376, 1]], "english", "elektron"],
  ["PEGR Last of the Mohicans Bk/MP3 CD (2)", [[1377, 1]], "english", "elektron"],
  ["PEGR Tales from Hans Andersen Bk/MP3 CD (2)", [[1378, 1]], "english", "elektron"],
  ["PEGR Mysterious Island Bk/MP3 CD (2)", [[1379, 1]], "english", "elektron"],
  ["PEGR Moby Dick Bk/MP3 CD (2)", [[1380, 1]], "english", "elektron"],
  ["PEGR King Arthur and the Knights of the Round Table Bk/MP3 CD (2)", [[1381, 1]], "english", "elektron"],
  ["PEGR Three Short Stories of Sherlock Holmes Bk/MP3 CD (2)", [[1382, 1]], "english", "elektron"],
  ["PEGR Voyages of Sindbad the Sailor Bk/MP3 CD (2)", [[1383, 1]], "english", "elektron"],
  ["PEGR Robinson Crusoe Bk/MP3 CD (2)", [[1384, 1]], "english", "elektron"],
  ["PEGR Pirates of the Caribbean: Curse of the Black Pearl Bk/MP3 CD (2)", [[1385, 1]], "english", "elektron"],
  ["PEGR Amazon Rainforest Book & MP3 Pck (2)", [[1386, 1]], "english", "elektron"],
  ["PEGR Robin Hood Bk/MP3 CD (2) OOP", [[1387, 1]], "english", "elektron"],
  ["PEGR Hamlet Bk/CD MP3 (3)", [[1388, 1]], "english", "elektron"],
  ["PEGR Turn of the Screw Bk/MP3 CD(3)", [[1389, 1]], "english", "elektron"],
  ["PEGR Stories from Shakespeare Bk/MP3 CD (3)", [[1390, 1]], "english", "elektron"],
  ["PEGR Cellist of Sarajevo Bk/MP3 CD (3)", [[1391, 1]], "english", "elektron"],
  ["PEGR Climb Bk/MP3 CD (3)", [[1392, 1]], "english", "elektron"],
  ["PEGR Canterbury Tales Bk/MP3 CD (3)", [[1393, 1]], "english", "elektron"],
  ["PEGR How to be an Alien Bk/MP3 CD (3)", [[1394, 1]], "english", "elektron"],
  ["PEGR Dr Jekyll & Hyde Bk/CD (6)", [[1395, 1]], "english", "elektron"],
  ["PEGR Braveheart Bk/MP3 CD (3)", [[1396, 1]], "english", "elektron"],
  ["PEGR Jungle Book Bk/MP3 CD (2)", [[1397, 1]], "english", "elektron"],
  ["PEAR Incredible Journey Bk/MP3 (3)", [[1398, 1]], "english", "elektron"],
  ["PEGR Black Cat and Other Stories Bk/MP3 CD (3)", [[1399, 1]], "english", "elektron"],
  ["PEGR Noughts and Crosses Bk/MP3 CD (3)", [[1400, 1]], "english", "elektron"],
  ["PEGR The Beatles Bk/MP3 CD (3)", [[1401, 1]], "english", "elektron"],
  ["PEGR Pirates of the Caribbean: Dead Man’s Chest Bk/MP3 CD (3)", [[1402, 1]], "english", "elektron"],
  ["PEGR No.1 Ladies Detective Agency Bk/MP3 CD (3)", [[1403, 1]], "english", "elektron"],
  ["PEGR Jim Smiley and His Jumping Frog Bk/MP3 CD (3)", [[1404, 1]], "english", "elektron"],
  ["PEGR:History of Britain Book & MP3 Pk (3)", [[1405, 1]], "english", "elektron"],
  ["PEGR Leaving Microsoft to Change the World Bk/MP3 CD (3)", [[1406, 1]], "english", "elektron"],
  ["PEGR Sherlock Holmes and the Mystery of Boscombe Pool Bk/MP3 CD (3)", [[1407, 1]], "english", "elektron"],
  ["PEGR Amistad Bk/MP3 CD (3)", [[1408, 1]], "english", "elektron"],
  ["PEGR Stories of Survival Bk/MP3 CD (3)", [[1409, 1]], "english", "elektron"],
  ["PEGR Island of Dr Moreau Bk/MP3 CD (3)", [[1410, 1]], "english", "elektron"],
  ["PEAR Charles Dickens Bk/MP3 (3)", [[1411, 1]], "english", "elektron"],
  ["PEGR Princess Diana Bk/MP3 CD (3)", [[1412, 1]], "english", "elektron"],
  ["PEGR Fall of the House of Usher and Other Stories Bk/MP3 CD (3)", [[1413, 1]], "english", "elektron"],
  ["PEGR Bourne Identity Bk/MP3 CD (4)", [[1414, 1]], "english", "elektron"],
  ["PEGR Alexander the Great Bk/MP3 CD (4)", [[1415, 1]], "english", "elektron"],
  ["PEGR Merchant of Venice Bk/MP3 CD (4)", [[1416, 1]], "english", "elektron"],
  ["PEGR Shakespeare - His Life and Plays Bk/MP3 CD (4)", [[1417, 1]], "english", "elektron"],
  ["PEGR Client Bk/MP3 CD (4)", [[1418, 1]], "english", "elektron"],
  ["PEGR Three Adventures of Sherlock Holmes Bk/MP3 CD (4)", [[1419, 1]], "english", "elektron"],
  ["PEGR King Solomons Mines Bk/MP3 CD (4)", [[1420, 1]], "english", "elektron"],
  ["PEGR Emma Bk/MP3 CD (4)", [[1421, 1]], "english", "elektron"],
  ["PEAR 1984 Bk/MP3 (2)", [[1422, 1]], "english", "elektron"],
  ["PEGR Evening Class Bk/MP3 CD (4)", [[1423, 1]], "english", "elektron"],
  ["PEGR Canterville Ghost and Other Stories Bk/MP3 CD (4)", [[1424, 1]], "english", "elektron"],
  ["PEGR Gone with the Wind 2 Bk (4)", [[1425, 1]], "english", "badiiy-l"],
  ["PEGR Checkmate Bk/MP3 CD (4)", [[1426, 1]], "english", "elektron"],
  ["PEGR Time Machine Bk/MP3 CD (4)", [[1427, 1]], "english", "elektron"],
  ["PEGR Dr Faustus Bk/MP3 CD (4)", [[1428, 1]], "english", "elektron"],
  ["PEGR Doll’s House and Other Stories Bk/MP3 CD (4)", [[1429, 1]], "english", "elektron"],
  ["PEGR Brethren Bk/MP3 CD (5)", [[1430, 1]], "english", "elektron"],
  ["PEGR Hound of the Baskervilles Bk/MP3 CD (5)", [[1431, 1]], "english", "elektron"],
  ["PEGR Mayor of Casterbridge Bk/MP3 CD (5)", [[1432, 1]], "english", "elektron"],
  ["PEGR Sherlock Holmes Short Stories Bk/MP3 CD (5)", [[1433, 1]], "english", "elektron"],
  ["PEGR Cold Mountain Bk/MP3 CD (5)", [[1434, 1]], "english", "elektron"],
  ["PEGR Taste and Other Tales Bk/MP3 CD (5)", [[1435, 1]], "english", "elektron"],
  ["PEGR Five People You Meet in Heaven Bk/MP3 CD (5)", [[1436, 1]], "english", "elektron"],
  ["PEGR Outstanding Short Stories Bk/MP3 CD (5)", [[1437, 1]], "english", "elektron"],
  ["PEGR British and American Short Stories Bk/MP3 CD (5)", [[1438, 1]], "english", "elektron"],
  ["PEGR Citadel Bk/MP3 CD (5)", [[1439, 1]], "english", "elektron"],
  ["PEGR Tales from Shakespeare Bk/MP3 CD (5)", [[1440, 1]], "english", "elektron"],
  ["PEGR Tale of Two Cities Bk/MP3 CD (5)", [[1441, 1]], "english", "elektron"],
  ["PEGR War of the Worlds Bk/MP3 CD (5)", [[1442, 1]], "english", "elektron"],
  ["PEGR Jane Eyre Bk/MP3 CD (5)", [[1443, 1]], "english", "elektron"],
  ["PEGR Misery Bk/MP3 CD (6)", [[1444, 1]], "english", "elektron"],
  ["PEGR Beach Bk/MP3 CD (6)", [[1445, 1]], "english", "elektron"],
  ["PEGR Brave New World Bk/CD (6)", [[1446, 1]], "english", "elektron"],
  ["PEGR Captain Corelli’s Mandolin Bk/MP3 CD (6)", [[1447, 1]], "english", "elektron"],
  ["PEGR Man from the South and Other Stories Bk/MP3 CD (6)", [[1448, 1]], "english", "elektron"],
  ["PEGR Saving Private Ryan Bk/MP3 CD (6)", [[1449, 1]], "english", "elektron"],
  ["PEGR Crime and Punishment Bk/MP3 CD (6)", [[1450, 1]], "english", "elektron"],
  ["PEGR Anna Karenina Bk/MP3 CD(6)", [[1451, 1]], "english", "elektron"],
  ["PEGR Animal Farm Bk/CD (6)", [[1452, 1]], "english", "elektron"],
  ["Tales of the Greek Heroes", [[1453, 1]], "english", "badiiy-l"],
  ["Grimms Fairy Tales", [[1454, 1]], "english", "badiiy-l"],
  ["Sherlock Holmes", [[1455, 1]], "english", "badiiy-l"],
  ["Surrounded by Idiots", [[1456, 1]], "english", "badiiy-l"],
  ["HOW TO TALK TO ANYONE PB", [[1457, 1]], "english", "badiiy-l"],
  ["The Circle", [[1458, 1]], "english", "badiiy-l"],
  ["The Amazing Maurice and his Educated Rod", [[1459, 1]], "english", "badiiy-l"],
  ["The Boy in the Striped Pyjamas", [[1460, 1]], "english", "badiiy-l"],
  ["The Curious Incident of theDog in the N", [[1461, 1]], "english", "badiiy-l"],
  ["Rowley Jeffersons AwesomeFriendly Spook", [[1462, 1]], "english", "badiiy-l"],
  ["Rowley Jeffersons AwesomeFriendly Adven", [[1463, 1]], "english", "badiiy-l"],
  ["Diary of an AwesomeFriendly Kid", [[1464, 1]], "english", "badiiy-l"],
  ["Peter Pan", [[1465, 1]], "english", "badiiy-l"],
  ["The Complete Short Novels", [[1466, 1]], "english", "badiiy-l"],
  ["The Book Thief", [[1467, 1]], "english", "badiiy-l"],
  ["The Girl in The Tower", [[1468, 1]], "english", "badiiy-l"],
  ["The Winter of the Witch", [[1469, 1]], "english", "badiiy-l"],
  ["The Bear and the Nightingale", [[1470, 1]], "english", "badiiy-l"],
  ["Such Charming Liars", [[1471, 1]], "english", "badiiy-l"],
  ["Unstoppable Us Volume 2", [[1472, 1]], "english", "badiiy-l"],
  ["Unstoppable Us Volume 1", [[1473, 1]], "english", "badiiy-l"],
  ["Tomorrow and Tomorrow and Tomorrow", [[1474, 1]], "english", "badiiy-l"],
  ["The Last Devil To Die", [[1475, 1]], "english", "badiiy-l"],
  ["The Catcher in the Rye", [[1476, 1]], "english", "badiiy-l"],
  ["The Brothers Hawthorne", [[1477, 1]], "english", "badiiy-l"],
  ["The Dinosaurs Diary", [[1478, 1]], "english", "badiiy-l"],
  ["The Da Vinci Code", [[1479, 1]], "english", "badiiy-l"],
  ["The Lost Symbol", [[1480, 1]], "english", "badiiy-l"],
  ["RAMADAN KAREEM PB", [[1481, 1]], "english", "badiiy-l"],
  ["The Classic Car Book", [[1482, 1]], "english", "badiiy-l"],
  ["The Master and Margarita", [[1483, 1]], "english", "badiiy-l"],
  ["The Idiot", [[1484, 1]], "english", "badiiy-l"],
  ["The Penguin Book of Modern British Short", [[1485, 1]], "english", "badiiy-l"],
  ["The Fault in Our Stars", [[1486, 1]], "english", "badiiy-l"],
  ["The Book You Wish Your Parents Had Read", [[1487, 1]], "english", "badiiy-l"],
  ["The Body Keeps the Score", [[1488, 1]], "english", "badiiy-l"],
  ["Thinking Fast and Slow", [[1489, 1]], "english", "badiiy-l"],
  ["The Little French Village ofBook Lovers", [[1490, 1]], "english", "badiiy-l"],
  ["The Secret Life of Walter Mitty", [[1491, 1]], "english", "badiiy-l"],
  ["The Bee Sting", [[1492, 1]], "english", "badiiy-l"],
  ["There are Rivers in the Sky", [[1493, 1]], "english", "badiiy-l"],
  ["The Box Man", [[1494, 1]], "english", "badiiy-l"],
  ["The Inheritance Games", [[1495, 1]], "english", "badiiy-l"],
  ["The Hawthorne Legacy", [[1496, 1]], "english", "badiiy-l"],
  ["The Summer I Turned Pretty", [[1497, 1]], "english", "badiiy-l"],
  ["The Thursday Murder Club", [[1498, 1]], "english", "badiiy-l"],
  ["The Stories of Ray Bradbury", [[1499, 1]], "english", "badiiy-l"],
  ["The Grandest Game", [[1500, 1]], "english", "badiiy-l"],
  ["The Handmaids Tale", [[1501, 1]], "english", "badiiy-l"],
  ["The Secret History", [[1502, 1]], "english", "badiiy-l"],
  ["Roald Dahl 16 CopyComplete Collection", [[1503, 1]], "english", "badiiy-l"],
  ["The Age of Dinosaurs: The Rise and", [[1504, 1]], "english", "badiiy-l"],
  ["FLAT STANLEY_FLAT STANLEY", [[1505, 1]], "english", "badiiy-l"],
  ["THE GIVER EMC FILM TIE-IN", [[1506, 1]], "english", "badiiy-l"],
  ["Wonder", [[1507, 1]], "english", "badiiy-l"],
  ["AUSTERE ACADEMY_SERIES OF U", [[1508, 1]], "english", "badiiy-l"],
  ["GANGSTA GRANNY PB", [[1509, 1]], "english", "badiiy-l"],
  ["GIANTS & JONESES PB", [[1510, 1]], "english", "badiiy-l"],
  ["1-2-3 Scream!", [[1511, 1]], "english", "badiiy-l"],
  ["RUNNING ON CRACKS PB", [[1512, 1]], "english", "badiiy-l"],
  ["PEAR Nightmare Before Christmas Bk/MP3 (2)", [[1513, 1]], "english", "elektron"],
  ["Caraval Garber, Stephanie", [[1514, 1]], "english", "badiiy-l"],
  ["Cinder (Repackaged Ed.) Meyer, Marissa", [[1515, 1]], "english", "badiiy-l"],
  ["You’ve Reached Sam (Intl E Thao, Dustin", [[1516, 1]], "english", "badiiy-l"],
  ["GALILEOS DREAM PB", [[1517, 1]], "english", "badiiy-l"],
  ["RED MARS PB", [[1518, 1]], "english", "badiiy-l"],
  ["BLUE MARS PB", [[1519, 1]], "english", "badiiy-l"],
  ["Legendary", [[1520, 1]], "english", "badiiy-l"],
  ["Kite Runner", [[1521, 1]], "english", "badiiy-l"],
  ["And the Mountains Echoed OME", [[1522, 1]], "english", "badiiy-l"],
  ["Thousand Splendid Suns OME", [[1523, 1]], "english", "badiiy-l"],
  ["RAMONA QUIMBY AGE 8 PB", [[1524, 1]], "english", "badiiy-l"],
  ["Sapiens", [[1525, 1]], "english", "badiiy-l"],
  ["Homo Deus", [[1526, 1]], "english", "badiiy-l"],
  ["Nexus", [[1527, 1]], "english", "badiiy-l"],
  ["How to Sound Realy Clever", [[1528, 1]], "english", "badiiy-l"],
  ["Football Legends Men’s 2025", [[1529, 1]], "english", "badiiy-l"],
  ["WORLD OF FOOTBALL PB", [[1530, 1]], "english", "badiiy-l"],
  ["POIROT-TAKEN AT THE FLOOD PB", [[1531, 1]], "english", "badiiy-l"],
  ["Cambridge International AS & A Level Physics Coursebook with Digital Access (2 Years) 3ed", [[1532, 30]], "cambridge", "cambridge"],
  ["Cambridge International AS & A Level Physics Workbook with Digital Access (2 Years)", [[1533, 30]], "cambridge", "cambridge"],
  ["Cambridge International AS & A Level Physics Practical Workbook", [[1534, 30]], "cambridge", "cambridge"],
  ["Cambridge International AS & A Level Physics Digital Teacher’s Resource Access Card", [[1535, 1]], "cambridge", "cambridge"],
  ["Cambridge IGCSE™ Physics Coursebook with Digital Access (2 Years)", [[1536, 24]], "cambridge", "cambridge"],
  ["Cambridge IGCSE™ Physics Workbook with Digital Access (2 Years)", [[1537, 24]], "cambridge", "cambridge"],
  ["Cambridge IGCSE™ Physics Practical Workbook with Digital Access (2 Years)", [[1538, 24]], "cambridge", "cambridge"],
  ["Cambridge IGCSE™ Chemistry Coursebook with Digital Access (2 Years)", [[1540, 25]], "cambridge", "cambridge"],
  ["Cambridge IGCSE™ Chemistry Digital Teacher’s Resource Access Card", [[1541, 1]], "cambridge", "cambridge"],
  ["Cambridge IGCSE™ Chemistry Workbook with Digital Access (2 Years)", [[1542, 25]], "cambridge", "cambridge"],
  ["Cambridge IGCSE™ Chemistry Practical Workbook with Digital Access (2 Years)", [[1543, 25]], "cambridge", "cambridge"],
  ["Cambridge International AS & A Level Chemistry Coursebook with Digital Access (2 Years)", [[1544, 15]], "cambridge", "cambridge"],
  ["Cambridge International AS & A Level Chemistry Workbook with Digital Access (2 Years)", [[1545, 15]], "cambridge", "cambridge"],
  ["Cambridge International AS & A Level Chemistry Digital Teacher’s Resource Access Card", [[1546, 1]], "cambridge", "cambridge"],
  ["Cambridge IGCSE™ Biology Coursebook with Digital Access (2 Years)", [[1547, 25]], "cambridge", "cambridge"],
  ["Cambridge IGCSE™ Biology Workbook with Digital Access (2 Years)", [[1548, 25]], "cambridge", "cambridge"],
  ["Cambridge IGCSE™ Biology Practical Workbook with Digital Access (2 Years)", [[1549, 25]], "cambridge", "cambridge"],
  ["Cambridge International AS & A Level Biology Coursebook with Digital Access (2 Years) 5ed", [[1551, 15]], "cambridge", "cambridge"],
  ["Cambridge International AS & A Level Biology Workbook with Digital Access (2 Years)", [[1552, 15]], "cambridge", "cambridge"],
  ["Cambridge International AS & A Level Biology Practical Workbook", [[1553, 15]], "cambridge", "cambridge"],
  ["Cambridge International AS & A Level Biology Digital Teacher’s Resource Access Card", [[1554, 2]], "cambridge", "cambridge"],
  ["Cambridge International AS & A Level Chemistry Practical workbook", [[1555, 15]], "cambridge", "cambridge"],
  ["Sir Gawain and the Green Knight", [[1556, 1]], "english", "badiiy-l"],
  ["PEGR I know Why the Caged Bird Sings Bk/MPЗ CD (6)", [[1557, 1]], "english", "badiiy-l"],
  ["Хоразм немислари ёхуд.Окмасчит вайроналари изидан ( рус тили)", [[1558, 5]], "history", "badiiy-k"],
  ["Хоразм немислари ёхуд.Окмасчит вайроналари изидан ( лотин )", [[1559, 5]], "history", "badiiy-k"],
  ["Хоразм немислари ёхуд.Окмасчит вайроналари изидан ( инглиз )", [[1560, 5]], "history", "badiiy-k"],
  ["Хоразм немислари ёхуд.Окмасчит вайроналари изидан ( кирил )", [[1561, 5]], "history", "badiiy-k"],
  ["Alisher Navoiy asarlari", [[1562, 31]], "uzlit", "badiiy-l"],
  ["Ijod bog‘idan guldasta 7 - son", [[1563, 2]], "uzlit", "badiiy-l"],
  ["Во имя чести и достоинства человека, во имя благополучия народа ( рус)", [[1564, 1]], "society", "badiiy-k"],
  ["Инсон кадри учун, эл-юрт фаровонлиги учун ( кирил)", [[1565, 2]], "society", "siyosiy"],
  ["Inson qadri uchun, Elyurt farovonligi uchun ( lotin)", [[1566, 2]], "society", "siyosiy"],
  ["Cambridge IGCSE English as a Second Language TEACHER’S RESOURCE with Digital Access", [[1567, 4]], "cambridge", "cambridge"],
  ["Cambridge IGCSE English a Second Language COURSEBOOK with Digital Access", [[1568, 50]], "cambridge", "cambridge"],
  ["Cambridge IGCSE English a Second Language WORKBOOK with Digital Access", [[1569, 50]], "cambridge", "cambridge"],
  ["Учебно-методической издание печатное. Digital Math SAT 1/2/3/4. Digital English SAT 1/2/3", [[1570, 168]], "lang", "oquv"],
  ["Knigi Pechatniye. Sport fiziologiyasi Sport turmush tarzi asoslari Milliy va harakatli o‘yinlar o‘qitish metodikasi Gimnastikani o‘rganish metodikasi Yengil atletikani o‘rganish metodikasi Suzishni o‘rganish metodikasi Voleybolni o‘qitish metodikasi Gandbol Sport turlarini o‘rgatish metodikasi (basketbol) Shaxmat Kurash va uni o‘qitish uslubiyati. O‘quv qo‘llanma Sport inshootlari", [[1571, 60]], "science", "oquv"]
];
// The donated fund (beg‘araz berilgan kitoblar, report of November 2026): [title, [[line in that report, copies, (label)], …], genre, label].
// Its copies are numbered B<line>-<copy>: B12-03 is the third copy of line 12.
const BEGARAZ = [
  ["Advanced Grammar in Use, Print/online, 3 Ed, Hewings", [[1, 2]], "lang", "oquv"],
  ["AIMSSEC Maths Teacher Support Series, Spiral bound, AIMSSEC", [[2, 1]], "science", "oquv"],
  ["AMAZING PHILANTHR_AMAZING P PB", [[3, 1]], "english", "ingliz"],
  ["AMAZING ENTREPREN_AMAZING P PB", [[4, 1]], "english", "ingliz"],
  ["AMAZING MATHEMATI_AMAZING P PB", [[5, 1]], "english", "ingliz"],
  ["Apollo's Gold Level 2, Paperback, 1 Ed, Moses", [[6, 1]], "english", "ingliz"],
  ["Approaches to Learning and Teaching Art & Design, Paperback, 1 Ed, Logan", [[7, 2]], "science", "oquv"],
  ["Approaches to Learning and Teaching Business and Economics, Paperback, 1 Ed, Gillespie", [[8, 2]], "science", "oquv"],
  ["Approaches to Learning and Teaching English as a Second Language, Paperback, 1 Ed, Cooze", [[9, 4]], "cambridge", "cambridge"],
  ["Approaches to Learning and Teaching Geography, Paperback, 1 Ed, Armitage", [[10, 2]], "science", "oquv"],
  ["Approaches to Learning and Teaching History, Paperback, Flint/Jack", [[11, 2]], "history", "oquv"],
  ["Approaches to Learning and Teaching Science, Paperback, 1 Ed, Winterbottom/de Winter", [[12, 4]], "science", "oquv"],
  ["Approaches to Learning and Teaching, Paperback, 1 Ed, Ellis/Harris", [[13, 2]], "science", "oquv"],
  ["Approaches to Learning Mathematics", [[14, 4]], "science", "oquv"],
  ["Attitudes to Language, Paperback, 1 Ed, Clayton/Giovanelli", [[15, 2]], "english", "ingliz"],
  ["breakthrough CLIL physics", [[16, 75]], "english", "ingliz"],
  ["breakthrough to CLIL biology Matthew Broderick", [[17, 75]], "english", "ingliz"],
  ["Breakthrough to CLIL FOR CHEMISTRY 14+", [[18, 75]], "english", "ingliz"],
  ["CAIE AL MATHS - 1 PURE", [[19, 7], [20, 21]], "cambridge", "cambridge"],
  ["CAIE AL MATHS - 1 STATS", [[21, 28]], "cambridge", "cambridge"],
  ["CAIE AL MATHS - 2 STATS", [[22, 28]], "cambridge", "cambridge"],
  ["CAIE AL MATHS - 2&3 PURE", [[23, 28]], "cambridge", "cambridge"],
  ["CAIE AL FURTHER MATHS - 1 PURE", [[24, 28]], "cambridge", "cambridge"],
  ["CAIE AL FURTHER MATHS - 2 PURE", [[25, 28]], "cambridge", "cambridge"],
  ["CAIE AL FURTHER MATHS - MECHAN", [[26, 28]], "cambridge", "cambridge"],
  ["CAIE AL FURTHER MATHS - STATS", [[27, 28]], "cambridge", "cambridge"],
  ["CAIE AL MATHS - MECHANICS", [[28, 28]], "cambridge", "cambridge"],
  ["CAMBRIDGE IGCSE ENG 2ND LAN SB", [[29, 56]], "cambridge", "cambridge"],
  ["CAMBRIDGE IGCSE ENG 2ND LAN TG", [[30, 8]], "cambridge", "cambridge"],
  ["CAMBRIDGE IGCSE ENG 2ND LAN WB", [[31, 56]], "cambridge", "cambridge"],
  ["CAMBRIDGE IGCSE ENG_CAMBRIDGE", [[32, 1]], "cambridge", "cambridge"],
  ["CAMBRIDGE IGCSE ENVIR MNGT SB", [[33, 2]], "cambridge", "cambridge"],
  ["CAMBRIDGE IGCSE ENVIR MNGT TG", [[34, 1]], "cambridge", "cambridge"],
  ["CAMBRIDGE International AS and A level Coursebook", [[35, 14]], "cambridge", "cambridge"],
  ["CAMBRIDGE LS MATHS WB7", [[36, 28]], "cambridge", "cambridge"],
  ["CAMBRIDGE LS MATHS SB7", [[37, 15]], "cambridge", "cambridge"],
  ["CAMBRIDGE LS MATHS TG7", [[38, 4]], "cambridge", "cambridge"],
  ["CAMBRIDGE LS MATHS TG8", [[39, 4]], "cambridge", "cambridge"],
  ["CAMBRIDGE LS MATHS 7 SB", [[40, 13]], "cambridge", "cambridge"],
  ["CAMBRIDGE LS MATHS 8 SB", [[41, 28]], "cambridge", "cambridge"],
  ["CAMBRIDGE LS MATHS 8 WB", [[42, 28], [112, 28]], "cambridge", "cambridge"],
  ["CAMBRIDGE LS MATHS 9 SB", [[43, 28], [44, 28]], "cambridge", "cambridge"],
  ["CAMBRIDGE LS MATHS 9 TG", [[45, 4]], "cambridge", "cambridge"],
  ["Cambridge ICT Starters 1 stage next steps", [[46, 84]], "cambridge", "cambridge"],
  ["Cambridge ICT Starters initial steps", [[47, 84]], "cambridge", "cambridge"],
  ["Cambridge ICT Starters, On Track stage 1", [[48, 84]], "cambridge", "cambridge"],
  ["Cambridge ICT Starters, St2 on track", [[49, 84]], "cambridge", "cambridge"],
  ["Cambridge ICT Starters, stage 2 Next steps", [[50, 84]], "cambridge", "cambridge"],
  ["Cambridge IGCSE Biology Math skills workbook", [[51, 28]], "cambridge", "cambridge"],
  ["Cambridge IGCSE Biology coursebook", [[52, 28]], "cambridge", "cambridge"],
  ["cambridge IGCSE Biology practical teacher's guide", [[53, 3]], "cambridge", "cambridge"],
  ["cambridge IGCSE Biology practical workbook", [[54, 28]], "cambridge", "cambridge"],
  ["cambridge IGCSE Biology revision guide Mary Jones", [[55, 1]], "cambridge", "cambridge"],
  ["cambridge IGCSE Biology revision guide lan J. Burton", [[56, 1]], "cambridge", "cambridge"],
  ["Cambridge IGCSE Biology workbook", [[57, 28]], "cambridge", "cambridge"],
  ["Cambridge IGCSE chemistry Coursebook", [[58, 28]], "cambridge", "cambridge"],
  ["Cambridge IGCSE Chemistry maths skills workbook", [[59, 28]], "cambridge", "cambridge"],
  ["Cambridge IGCSE chemistry practical teacher's guide", [[60, 3]], "cambridge", "cambridge"],
  ["Cambridge IGCSE chemistry REVISION GUIDE", [[61, 1]], "cambridge", "cambridge"],
  ["Cambridge IGCSE chemistry workbook", [[62, 28]], "cambridge", "cambridge"],
  ["CAMBRIDGE IGCSE GEOGR_CAMBRIDG", [[63, 2]], "cambridge", "cambridge"],
  ["Cambridge IGCSE Physics coursebook", [[64, 28]], "cambridge", "cambridge"],
  ["Cambridge IGCSE Physics Math skills workbook", [[65, 28]], "cambridge", "cambridge"],
  ["Cambridge IGCSE Physics practical teacher's guide", [[66, 3]], "cambridge", "cambridge"],
  ["Cambridge IGCSE physics Revision guide", [[67, 1]], "cambridge", "cambridge"],
  ["Cambridge IGCSE Practical workbook", [[68, 28]], "cambridge", "cambridge"],
  ["Cambridge IGCSE Revision guide", [[69, 1]], "cambridge", "cambridge"],
  ["Cambridge IGCSE® and O Level Computer Science for python", [[70, 56]], "cambridge", "cambridge"],
  ["Cambridge IGCSE® and O Level Computer Science, CD-ROM, Ellis", [[71, 3]], "cambridge", "cambridge"],
  ["Cambridge IGCSE® and O Level Global Perspectives, CD-ROM, Laycock", [[72, 2]], "cambridge", "cambridge"],
  ["Cambridge IGCSE® and O Level Global Perspectives, Paperback, Laycock", [[73, 2]], "cambridge", "cambridge"],
  ["Cambridge IGCSE® Biology, CD-ROM, Jones/Jones", [[74, 3]], "cambridge", "cambridge"],
  ["Cambridge IGCSE® Chemistry, CD-ROM, Harwood/Lodge", [[75, 3]], "cambridge", "cambridge"],
  ["Cambridge IGCSE® Combined and Co-ordinated Sciences, DVD-ROM, Jones et al", [[76, 3]], "cambridge", "cambridge"],
  ["Cambridge IGCSE® Combined and Co-ordinated Sciences, Mixed Media, Jones et al", [[77, 28]], "cambridge", "cambridge"],
  ["Cambridge IGCSE® Combined and Co-ordinated Sciences, Paperback, Harwood/Lodge", [[78, 28]], "cambridge", "cambridge"],
  ["Cambridge IGCSE® Combined and Co-ordinated Sciences, Paperback, Jones", [[79, 28]], "cambridge", "cambridge"],
  ["Cambridge IGCSE® Combined and Co-ordinated Sciences, Paperback, Sang", [[80, 28]], "cambridge", "cambridge"],
  ["Cambridge IGCSE® Computer Science coursebook", [[81, 56]], "cambridge", "cambridge"],
  ["Cambridge IGCSE® Computer Science programming book", [[82, 56]], "cambridge", "cambridge"],
  ["Cambridge IGCSE® ICT, CD-ROM, Wright/Taylor", [[83, 2]], "cambridge", "cambridge"],
  ["Cambridge IGCSE® ICT, Mixed Media, 2 Ed, Wright/Taylor", [[84, 2]], "cambridge", "cambridge"],
  ["Cambridge IGCSE® Physics, CD-ROM, Sang", [[85, 3]], "cambridge", "cambridge"],
  ["Cambridge IGCSE® Physics, Paperback, Sang", [[86, 28]], "cambridge", "cambridge"],
  ["Cambridge International AS & A Level Global Perspectives & Research, CD-ROM, Towsey", [[87, 2]], "cambridge", "cambridge"],
  ["Cambridge International AS & A Level Global Perspectives & Research, Paperback, Towsey", [[88, 2]], "cambridge", "cambridge"],
  ["Cambridge International AS & A Level IT, Mixed Media, 1 Ed, Long/Lawrey/Ellis", [[89, 28]], "cambridge", "cambridge"],
  ["Cambridge International AS & A Level Physics", [[90, 28]], "cambridge", "cambridge"],
  ["Cambridge International AS and A Chemistry coursebook", [[91, 28]], "cambridge", "cambridge"],
  ["Cambridge International AS and A chemistry practical workbook", [[92, 28]], "cambridge", "cambridge"],
  ["Cambridge International AS and A Chemistry workbook", [[93, 28]], "cambridge", "cambridge"],
  ["Cambridge international AS and A level biology practical teacher's guide", [[94, 2]], "cambridge", "cambridge"],
  ["Cambridge international AS and A level biology revision guide", [[95, 1]], "cambridge", "cambridge"],
  ["Cambridge international AS and A level biology Practical workbook", [[96, 28]], "cambridge", "cambridge"],
  ["Cambridge international AS and A level biology coursebook", [[97, 28]], "cambridge", "cambridge"],
  ["Cambridge international AS and A level biology workbook", [[98, 28]], "cambridge", "cambridge"],
  ["Cambridge International AS and A Level Biology, CD-ROM, Bradfield et al", [[99, 2]], "cambridge", "cambridge"],
  ["Cambridge International AS and A level Chemistry practical teacher's guide", [[100, 2]], "cambridge", "cambridge"],
  ["Cambridge International AS and A Level Chemistry, CD-ROM, Wooster/Ryan/Norris", [[101, 2]], "cambridge", "cambridge"],
  ["Cambridge International AS and A Level English Language, Digi Acces Key, 2 Ed, Creamer et al", [[102, 2]], "cambridge", "cambridge"],
  ["Cambridge international AS and A level physics coursebook", [[103, 28]], "cambridge", "cambridge"],
  ["Cambridge international AS and A level physics revision guide", [[104, 1]], "cambridge", "cambridge"],
  ["cambridge international AS and A level Physics workbook", [[105, 28]], "cambridge", "cambridge"],
  ["Cambridge International AS and A Level Physics, CD-ROM, Sang et al", [[106, 2]], "cambridge", "cambridge"],
  ["Cambridge international AS and A level practical teacher's guide", [[107, 2]], "cambridge", "cambridge"],
  ["Cambridge International AS and A level Revisoin Guide", [[108, 1]], "cambridge", "cambridge"],
  ["Cambridge International AS and A Level Thinking Skills, Digi Acces Key, 1 Ed, Matthews", [[109, 1]], "cambridge", "cambridge"],
  ["Cambridge International AS Level English General Paper, Paperback, 1 Ed, Pavich", [[110, 2]], "cambridge", "cambridge"],
  ["CAMBRIDGE LS MATHS 7 WB", [[111, 28]], "cambridge", "cambridge"],
  ["CAMBRIDGE LS MATHS 9 WB", [[113, 28]], "cambridge", "cambridge"],
  ["CHECKPOINT SCIENCE WB 7", [[114, 28]], "cambridge", "cambridge"],
  ["CHECKPOINT SCIENCE 8 WB", [[115, 28]], "cambridge", "cambridge"],
  ["CHECKPOINT SCIENCE 9 WB", [[116, 28]], "cambridge", "cambridge"],
  ["CHECKPOINT SCIENCE 7 TG", [[117, 4]], "cambridge", "cambridge"],
  ["CHECKPOINT SCIENCE 8 SB", [[118, 28]], "cambridge", "cambridge"],
  ["CHECKPOINT SCIENCE 8 TG", [[119, 4]], "cambridge", "cambridge"],
  ["CHECKPOINT SCIENCE 9 SB", [[120, 28]], "cambridge", "cambridge"],
  ["CHECKPOINT SCIENCE SB 7", [[121, 28]], "cambridge", "cambridge"],
  ["CHECKPOINT SCIENCE TG 9", [[122, 4]], "cambridge", "cambridge"],
  ["CIE A LEVEL ART AND DESIGN", [[123, 2]], "english", "ingliz"],
  ["CIE A LEVEL DIGITAL MEDIA", [[124, 1]], "english", "ingliz"],
  ["Circle Games Level 2, Paperback, Brennan/Prowse", [[125, 1]], "english", "ingliz"],
  ["CLIL Essentials for Secondary School Teachers, Paperback, 1 Ed, Mehisto/Ting", [[126, 1]], "english", "ingliz"],
  ["CLIL in Context Practical Guidance for Educators, Paperback, Genesee/Hamayan", [[127, 1]], "english", "ingliz"],
  ["Coding Club Python Basics Level 1, Paperback, 1 Ed, Roffey", [[128, 84]], "english", "ingliz"],
  ["Coding Club Python: Interactive Adventures Supplement 2, Spiral bound, 1 Ed, Roffey", [[129, 84]], "english", "ingliz"],
  ["Coding Club Python: Programming Art Supplement 1, Spiral bound, Roffey", [[130, 84]], "english", "ingliz"],
  ["Coding Club, Paperback, Langley", [[131, 84]], "english", "ingliz"],
  ["Coding Club1ed Level 3 Python: Building Big Apps, Paperback, 1 Ed, Roffey", [[132, 84]], "english", "ingliz"],
  ["Coding Clubled Level 2 Python: Next Steps, Paperback, 1 Ed, Roffey", [[133, 84]], "english", "ingliz"],
  ["Designing and Implementing a Professional Development Programme, Paperback, 1 Ed, Ellams", [[134, 1]], "english", "ingliz"],
  ["Dragons' Eggs Level 5 Upper-intermediate, Paperback, Newsome", [[135, 1]], "english", "ingliz"],
  ["ELT READERS AMAZING LEADERS", [[136, 1]], "english", "ingliz"],
  ["ELT READERS AMAZING SCIENTISTS", [[137, 1]], "english", "ingliz"],
  ["ELT READERS-AMAZING SCIENTI_PB", [[138, 1]], "english", "ingliz"],
  ["ELT READERS AMAZING COMPOSERS", [[139, 1]], "english", "ingliz"],
  ["ELT READERS-AMAZING ARCHITE_PB", [[140, 1]], "english", "ingliz"],
  ["ELT READERS-AMAZING EXPLORE_PB", [[141, 1]], "english", "ingliz"],
  ["ELT READERS-AMAZING INVENTO_PB", [[142, 1]], "english", "ingliz"],
  ["ELT READERS-AMAZING THINKER_PB", [[143, 1]], "english", "ingliz"],
  ["ELT READERS-AMAZING WRITERS_PB", [[144, 1]], "english", "ingliz"],
  ["English Vocabulary in Use Pre-intermediate and Intermediate, Print/online, 4 Ed, Redman/Edwards", [[145, 2]], "english", "ingliz"],
  ["Essential Grammar in Use, Print/online, 4 Ed, Murphy", [[146, 2]], "lang", "oquv"],
  ["Excellence in Bilingual Education, Paperback, 1 Ed, Mehisto", [[147, 1]], "english", "ingliz"],
  ["Forget to Remember Level 5 Upper-intermediate, Paperback, Maley", [[148, 1]], "english", "ingliz"],
  ["Found: Discovery and Recovery Intermediate, Print/online, Sargent", [[149, 1]], "english", "ingliz"],
  ["Genius Beginning, Print/online, Maule", [[150, 1]], "english", "ingliz"],
  ["GROUP WORK_ACADEMIC SKILLS PB", [[151, 2]], "english", "ingliz"],
  ["Help! Level 1, Paperback, Prowse", [[152, 1]], "english", "ingliz"],
  ["How I Met Myself Level 3, Paperback, Hill", [[153, 1]], "english", "ingliz"],
  ["IGCSE ADDITIONAL MATHS SB", [[154, 56]], "cambridge", "cambridge"],
  ["IGCSE ART AND DESIGN SB", [[155, 2]], "cambridge", "cambridge"],
  ["IGCSE ART AND DESIGN TG", [[156, 1]], "cambridge", "cambridge"],
  ["IGCSE BUSINESS STUDIES SB", [[157, 2]], "cambridge", "cambridge"],
  ["IGCSE BUSINESS STUDIES TG", [[158, 1]], "cambridge", "cambridge"],
  ["IGCSE BUSINESS coursbook", [[159, 51]], "cambridge", "cambridge"],
  ["IGCSE ECONOMICS SB", [[160, 28]], "cambridge", "cambridge"],
  ["IGCSE ECONOMICS TG", [[161, 2]], "cambridge", "cambridge"],
  ["IGCSE A. A&S ECONOMICS coursbook", [[162, 31]], "cambridge", "cambridge"],
  ["IGCSE GEOGRAPHY TG", [[163, 1]], "cambridge", "cambridge"],
  ["IGCSE MATHS SB", [[164, 56]], "cambridge", "cambridge"],
  ["Pemberton Mathematics for IGCSE Extendent", [[165, 56]], "cambridge", "cambridge"],
  ["IGCSE ADDITIONAL MATHS TG", [[166, 8]], "cambridge", "cambridge"],
  ["IGCSE D&T SB", [[167, 2]], "cambridge", "cambridge"],
  ["IGCSE D&T TG", [[168, 1]], "cambridge", "cambridge"],
  ["In the Shadow of the Mountain Level 5, Paperback, Naylor", [[169, 1]], "english", "ingliz"],
  ["Introduction to English as a Second Language, Mixed Media, Lucantoni", [[170, 1]], "cambridge", "cambridge"],
  ["Introduction to English as a Second Language, Paperback, Lucantoni", [[171, 1]], "cambridge", "cambridge"],
  ["Language and Gender, Paperback, 1 Ed, Titjen/Clayton/Giovanelli", [[172, 2]], "english", "ingliz"],
  ["Language and Power, Paperback, 1 Ed, Ives et al", [[173, 2]], "english", "ingliz"],
  ["Language Awareness in Teaching, Paperback, Chadwick", [[174, 1]], "english", "ingliz"],
  ["Language Change, Paperback, 1 Ed, Cushing/Clayton/Giovanelli", [[175, 2]], "english", "ingliz"],
  ["Language Development, Paperback, 1 Ed, Rudman et al", [[176, 2]], "english", "ingliz"],
  ["Language Diversity and World Englishes, Paperback, 1 Ed, Clayton/Drummond/Giovanelli", [[177, 2]], "english", "ingliz"],
  ["LECTURES_ACADEMIC SKILLS PB", [[178, 2]], "english", "ingliz"],
  ["Life on the Edge: Extreme Homes Intermediate, Print/online, Sargent", [[179, 1]], "english", "ingliz"],
  ["Life Online: The Digital Age Low Intermediate, Print/online, O'Dell", [[180, 1]], "english", "ingliz"],
  ["Losing It: The Meaning of Loss Intermediate, Print/online, Sargent", [[181, 1]], "english", "ingliz"],
  ["Money Tree: The Business of Organics High Intermediate, Print/online, Shackleton/Turner", [[182, 1]], "english", "ingliz"],
  ["Narrative, Paperback, 1 Ed, Giovanelli/Clayton", [[183, 2]], "english", "ingliz"],
  ["Nothing but the Truth Level 4, Paperback, Kershaw", [[184, 1]], "english", "ingliz"],
  ["One Day Level 2, Paperback, Naylor", [[185, 1]], "english", "ingliz"],
  ["Our Green Future Intermediate, Print/online, Naughton", [[186, 1]], "english", "ingliz"],
  ["PRESENTING ACADEMIC SKILLS SER", [[187, 2]], "english", "ingliz"],
  ["RESEARCH ACADEMIC SKILLS SERIE", [[188, 2]], "english", "ingliz"],
  ["Scott Thornbury's 30 Language Teaching Methods, Paperback, 1 Ed, Thornbury", [[189, 2]], "english", "ingliz"],
  ["Solo Saxophone Level 6 Advanced, Paperback, Harmer", [[190, 1]], "english", "ingliz"],
  ["Steps to Academic Writing, Paperback, 1 Ed, Barry", [[191, 2]], "english", "ingliz"],
  ["Superbird Level 2, Paperback, Tomlinson", [[192, 1]], "english", "ingliz"],
  ["Survival Guide: Lost in the Mountains Low Intermediate, Print/online, O'Dell", [[193, 1]], "english", "badiiy-l"],
  ["Tales of the Supernatural Level 3, Paperback, Brennan/Prowse", [[194, 1]], "english", "badiiy-l"],
  ["Teaching Probability, Paperback, Gage/Spiegelhalter", [[195, 1]], "science", "oquv"],
  ["Teaching Statistics, Paperback, Macey/Hornby", [[196, 1]], "science", "oquv"],
  ["Text Analysis and Representation, Paperback, 1 Ed, Cushing/Clayton/Giovanelli", [[197, 2]], "english", "ingliz"],
  ["The Bucket List Upper Intermediate, Print/online, Schreyer", [[198, 1]], "english", "ingliz"],
  ["The City Experiment: Rebuilding Greensburg, Kansas Low Intermediate, Print/online, Walker", [[199, 1]], "english", "ingliz"],
  ["The Fruitcake Special and Other Stories Level 4, Paperback, Brennan", [[200, 1]], "english", "badiiy-l"],
  ["The Lady in White Level 4, Paperback, Campbell", [[201, 1]], "english", "ingliz"],
  ["The Language of Literature, Paperback, 1 Ed, Giovanelli/Mason/Clayton", [[202, 2]], "english", "ingliz"],
  ["The Science of Heat Low Intermediate, Print/online, Harris", [[203, 1]], "english", "ingliz"],
  ["The Science of Light Low Intermediate, Print/online, O'Dell", [[204, 1]], "english", "ingliz"],
  ["Think Level 1 TG", [[205, 5]], "english", "ingliz"],
  ["Think Level 1, WB", [[206, 80]], "english", "ingliz"],
  ["Think Level 1, CD-Audio, Puchta/Stranks/Lewis-Jones", [[207, 5]], "school", "elektron"],
  ["Think Level 1, DVD video, Puchta/Stranks/Lewis-Jones", [[208, 5]], "school", "elektron"],
  ["Think Level 1, DVD-ROM, Puchta/Stranks/Lewis-Jones", [[209, 5]], "school", "elektron"],
  ["Think Level 1, SB", [[210, 80]], "english", "ingliz"],
  ["Think Level 2 WB", [[211, 128]], "english", "ingliz"],
  ["Think Level 2 SB", [[212, 128]], "english", "ingliz"],
  ["Think Level 2 TB", [[213, 5]], "english", "ingliz"],
  ["Think Level 2, CD-Audio, Puchta/Stranks/Lewis-Jones", [[214, 5]], "school", "elektron"],
  ["Think Level 2, DVD video, Puchta/Stranks/Lewis-Jones", [[215, 5]], "school", "elektron"],
  ["Think Level 2, DVD-ROM, Puchta/Stranks/Lewis-Jones", [[216, 5]], "school", "elektron"],
  ["Think Level 3 TB", [[217, 5]], "english", "ingliz"],
  ["Think Level 3, CD-Audio, Puchta/Stranks/Lewis-Jones", [[218, 5]], "school", "elektron"],
  ["Think Level 3, DVD video, Puchta/Stranks/Lewis-Jones", [[219, 5]], "school", "elektron"],
  ["Think Level 3, DVD-ROM, Puchta/Stranks/Lewis-Jones", [[220, 5]], "school", "elektron"],
  ["Think Level 3, SB", [[221, 80]], "english", "ingliz"],
  ["Think Level 3, WB", [[222, 80]], "english", "ingliz"],
  ["Think Level 4 SB", [[223, 80]], "english", "ingliz"],
  ["Think Level 4 TB", [[224, 5]], "english", "ingliz"],
  ["Think Level 4 WB", [[225, 80]], "english", "ingliz"],
  ["Think Level 4, CD-Audio, Puchta/Stranks/Lewis-Jones", [[226, 5]], "school", "elektron"],
  ["Think Level 4, DVD video, Puchta/Stranks/Lewis-Jones", [[227, 5]], "school", "elektron"],
  ["Think Level 4, DVD-ROM, Puchta/Stranks/Lewis Jones", [[228, 5]], "school", "elektron"],
  ["Think Level 5 SB", [[229, 80]], "english", "ingliz"],
  ["Think Level 5 WB", [[230, 80]], "english", "ingliz"],
  ["Think Level 5, CD-Audio, Puchta/Stranks/Lewis-Jones", [[231, 5]], "school", "elektron"],
  ["Think Level 5, DVD video, Puchta/Stranks/Lewis-Jones", [[232, 5]], "school", "elektron"],
  ["Think Level 5, DVD-ROM, Puchta/Stranks/Lewis-Jones", [[233, 5]], "school", "elektron"],
  ["Think Starter SB", [[234, 56]], "english", "ingliz"],
  ["Think Starter TB", [[235, 5]], "english", "ingliz"],
  ["Think Starter WB", [[236, 56]], "english", "ingliz"],
  ["Think Starter, CD-Audio, Puchta/Stranks/Lewis-Jones", [[237, 5]], "school", "elektron"],
  ["Think Starter, DVD video, Puchta/Stranks/Lewis-Jones", [[238, 5]], "school", "elektron"],
  ["Think Starter, DVD-ROM, Puchta/Stranks/Lewis-Jones", [[239, 5]], "school", "elektron"],
  ["Thinking Skills, Paperback, 3 Ed, Dawes et al", [[240, 1]], "english", "ingliz"],
  ["True Colors Intermediate, Print/online, Naughton", [[241, 1]], "english", "ingliz"],
  ["Up in the Air: Our Fight Against Gravity Intermediate, Print/online, Shackleton/Turner", [[242, 1]], "english", "ingliz"],
  ["Wonders of the World High Beginning, Print/online, Harris", [[243, 1]], "english", "ingliz"],
  ["WRITING ACADEMIC SKILLS SERIES", [[244, 2]], "english", "ingliz"],
  ["Young and Amazing: Teens at the Top High Beginning, Print/online, Beaver", [[245, 1]], "english", "ingliz"],
  ["Erkin Vohidov \"O’zbegim\"", [[246, 5]], "uzlit", "badiiy-l"],
  ["\"Xamsa\"", [[247, 3]], "uzlit", "badiiy-l"],
  ["\"Odam Amfibiya\"", [[248, 5]], "uzlit", "badiiy-l"],
  ["\"Uch mushkityor\"", [[249, 1]], "uzlit", "badiiy-l"],
  ["\"Bolalik xotiralarim\"", [[250, 7]], "uzlit", "badiiy-l"],
  ["\"O’tmishdan ertaklar\"", [[251, 5]], "kids", "badiiy-l"],
  ["\"Mittivoy va Korilson\"", [[252, 1]], "uzlit", "badiiy-l"],
  ["H.N. Bobekov. \"Temur tuzuklari\"", [[253, 2]], "uzlit", "badiiy-l"],
  ["\"Millionerga aylangan qorovul\"", [[254, 1]], "uzlit", "badiiy-l"],
  ["\"Jelsemino yolg’onchilar mamlakatida\"", [[255, 2]], "uzlit", "badiiy-l"],
  ["\"Abdulla Qodiriy\"", [[256, 10]], "uzlit", "badiiy-l"],
  ["\"Amur Temur sulolasi\" P.Ravshanov", [[257, 1]], "uzlit", "badiiy-l"],
  ["\"Avf\"", [[258, 10]], "uzlit", "badiiy-l"],
  ["\"Bunda bulbul kitob o’qiydi\"", [[259, 10]], "uzlit", "badiiy-l"],
  ["\"Buni xayot deydilar\"", [[260, 10]], "uzlit", "badiiy-l"],
  ["\"Buyuk uyg’onish\"", [[261, 10]], "uzlit", "badiiy-l"],
  ["\"Buyurmagan boylik\" jaxon adabiyoti", [[262, 1]], "uzlit", "badiiy-l"],
  ["\"Charxpalak\" Toxir Malik", [[263, 2]], "uzlit", "badiiy-l"],
  ["\"Diyonat\" O.Yokubov", [[264, 1]], "uzlit", "badiiy-l"],
  ["\"Erkin qushlar nafasi\"", [[265, 10]], "uzlit", "badiiy-l"],
  ["\"Iblis devori' Toxip Malik", [[266, 2]], "uzlit", "badiiy-l"],
  ["\"Ikki kalb uchrashuvi\"", [[267, 11]], "uzlit", "badiiy-l"],
  ["\"Ilk parvoz\"", [[268, 10]], "uzlit", "badiiy-l"],
  ["\"Koinot himoyachisi\"", [[269, 10]], "uzlit", "badiiy-l"],
  ["\"Komillik istagi\"", [[270, 10]], "uzlit", "badiiy-l"],
  ["\"Ko'xna dunyo\" Odil Yokubov", [[271, 1]], "uzlit", "badiiy-l"],
  ["\"Kumush yog’dular\"", [[272, 10]], "uzlit", "badiiy-l"],
  ["\"Mashxur kishilar xayotidan\" D.Karnegi", [[273, 1]], "uzlit", "badiiy-l"],
  ["\"Matonat manzumasi\"", [[274, 10]], "uzlit", "badiiy-l"],
  ["\"Matonat madhiyasi\"", [[275, 10]], "uzlit", "badiiy-l"],
  ["\"Mening yulduzlarim\" E.Voxidov", [[276, 2]], "uzlit", "badiiy-l"],
  ["\"Merosxo’r\"", [[277, 10]], "uzlit", "badiiy-l"],
  ["\"Moviy qo’shiq\"", [[278, 10]], "uzlit", "badiiy-l"],
  ["\"Mungli ko'zlar' X.To'xtaboyev", [[279, 1]], "uzlit", "badiiy-l"],
  ["\"Navoiy\" Oybek", [[280, 2]], "uzlit", "badiiy-l"],
  ["\"Nazm ul javoxir\"", [[281, 10]], "uzlit", "badiiy-l"],
  ["\"O'n sakkizga kirmagan kim bor\"", [[282, 1]], "uzlit", "badiiy-l"],
  ["\"Orzular soxili\"", [[283, 10]], "uzlit", "badiiy-l"],
  ["\"Osiy banda\" O.Yokubov", [[284, 1]], "uzlit", "badiiy-l"],
  ["\"Osiy banda\" O.Yoqubov", [[285, 2]], "uzlit", "badiiy-l"],
  ["\"O'zbegim\" Erkin Voxidov", [[286, 1]], "uzlit", "badiiy-l"],
  ["\"Ozod vatan saodati\" 5 tom", [[287, 25]], "uzlit", "badiiy-l"],
  ["\"Qafasdan qutilgan qush\"", [[288, 10]], "uzlit", "badiiy-l"],
  ["\"Qalbning to’rt fasli\"", [[289, 10]], "uzlit", "badiiy-l"],
  ["\"Qaqnus parvozi\"", [[290, 10]], "uzlit", "badiiy-l"],
  ["\"Qaydasan bolaligim\" X.To'xtaboyev", [[291, 2]], "uzlit", "badiiy-l"],
  ["\"Qiyomat\" Ch. Aytmatov", [[292, 2]], "world", "badiiy-l"],
  ["\"Qo’noq\"", [[293, 10]], "uzlit", "badiiy-l"],
  ["\"Qoshinga tekkizma qalamni\" Amiriy", [[294, 4]], "uzlit", "badiiy-l"],
  ["\"Qutlug' qon\" Oybek", [[295, 1]], "uzlit", "badiiy-l"],
  ["\"Quyosh kulib boqadi\"", [[296, 10]], "uzlit", "badiiy-l"],
  ["\"Raqqos yaproqchalar\"", [[297, 10]], "uzlit", "badiiy-l"],
  ["\"Saxrodagi muxabbat\"", [[298, 10]], "uzlit", "badiiy-l"],
  ["\"Saylanma\" M.Yusuf", [[299, 1]], "uzlit", "badiiy-l"],
  ["\"Sen baxorni sog’inmadingmi\"", [[300, 10]], "uzlit", "badiiy-l"],
  ["\"Sevgi shunday navbaxorki\" E.Voxidov", [[301, 1]], "uzlit", "badiiy-l"],
  ["\"She’riy laxzalar\"", [[302, 10]], "uzlit", "badiiy-l"],
  ["\"Shum bola\" G'.G'ulom", [[303, 3]], "uzlit", "badiiy-l"],
  ["\"Sog’inch suvratlari\"", [[304, 10]], "uzlit", "badiiy-l"],
  ["\"Soxibqironni anglash\"", [[305, 13]], "uzlit", "badiiy-l"],
  ["\"Soyabon\"", [[306, 10]], "uzlit", "badiiy-l"],
  ["\"Suv ostida Sakson ming kilometr\"", [[307, 2]], "uzlit", "badiiy-l"],
  ["\"Tafakkur kemasi\"", [[308, 10]], "uzlit", "badiiy-l"],
  ["\"Tamaddun izlar\"", [[309, 10]], "uzlit", "badiiy-l"],
  ["\"Tirik tosh\"", [[310, 10]], "uzlit", "badiiy-l"],
  ["\"Tom Soyerning boshdan kechirganlari\"", [[311, 5]], "uzlit", "badiiy-l"],
  ["\"Tong otmoqda\"", [[312, 10]], "uzlit", "badiiy-l"],
  ["\"Uyalchang chuvalchang\"", [[313, 10]], "uzlit", "badiiy-l"],
  ["\"Vatan quyoshi\"", [[314, 10]], "uzlit", "badiiy-l"],
  ["\"Voy onajon\" T.Malik", [[315, 2]], "uzlit", "badiiy-l"],
  ["\"Xalovat\" Toxir Malik", [[316, 1]], "uzlit", "badiiy-l"],
  ["\"Xalq bo'l elim\" M.Yusuf", [[317, 1]], "uzlit", "badiiy-l"],
  ["\"Xalq ichiga boraylik\"", [[318, 10]], "uzlit", "badiiy-l"],
  ["\"Xaqiqat jamoli\"", [[319, 10]], "uzlit", "badiiy-l"],
  ["\"Xayolimda bo'lding uzun kun\" X.Olimjon", [[320, 1]], "uzlit", "badiiy-l"],
  ["\"Xayotning besh tortig'i\" Mark Tven", [[321, 1]], "world", "badiiy-l"],
  ["\"Yangilanayotgan O’zbekiston\"", [[322, 10]], "uzlit", "badiiy-l"],
  ["\"Yolg’iz\"", [[323, 1]], "uzlit", "badiiy-l"],
  ["\"Yolg’iz\" Xurshid Do'stmuhammad", [[324, 9]], "uzlit", "badiiy-l"],
  ["\"Yolg'on umidlar dashti\" T.Malik", [[325, 1]], "uzlit", "badiiy-l"],
  ["\"Yorug’ daricha\"", [[326, 10]], "uzlit", "badiiy-l"],
  ["\"Yozuvchining bog’i\"", [[327, 10]], "uzlit", "badiiy-l"],
  ["\"Yurt o’g’loni\"", [[328, 10]], "uzlit", "badiiy-l"],
  ["\"Yuzma-yuz\" Ch.Aytmatov", [[329, 1]], "world", "badiiy-l"],
  ["\"Zamondoshlar xotirasi\"", [[330, 10]], "uzlit", "badiiy-l"],
  ["1.Futbol", [[331, 3]], "science", "oquv"],
  ["100 bilan yuzlashib yuring", [[332, 1]], "science", "oquv"],
  ["100 Mumtoz faylasuf", [[333, 1]], "science", "oquv"],
  ["101 bilan yuzlashib yuring", [[334, 1]], "science", "oquv"],
  ["45-maydon", [[335, 2]], "science", "oquv"],
  ["500 xarakatli o’yinlar", [[336, 1]], "science", "oquv"],
  ["6 tilda rasmli mavzuli lug'at", [[337, 1]], "lang", "oquv"],
  ["A. Cho'lpon \"Kecha va kunduz\"", [[338, 2]], "uzlit", "badiiy-l"],
  ["A. Dyuma \"Graf Monte Kristo\" 2-qism", [[339, 2]], "world", "badiiy-l"],
  ["A. Dyuma \"Uch mushketyor\"", [[340, 1]], "world", "badiiy-l"],
  ["A. Fitrat \"Abulfayzxon\"", [[341, 2]], "uzlit", "badiiy-l"],
  ["A. Konan Doyl \"Sherlok Holms\" 1-qism", [[342, 1]], "world", "badiiy-l"],
  ["A. Konan Doyl \"Sherlok Holms\" 3-qism", [[343, 2]], "world", "badiiy-l"],
  ["A. Lutfiy Qoronchi \"O'gay ona\"", [[344, 1]], "uzlit", "badiiy-l"],
  ["A. Navoiy \"G'urbatda g'arib\"", [[345, 2]], "uzlit", "badiiy-l"],
  ["A. Navoiy \"Lison ut tayr\"", [[346, 2]], "uzlit", "badiiy-l"],
  ["A. Navoiy \"Mahbub ul qulub\"", [[347, 2]], "uzlit", "badiiy-l"],
  ["A. Navoiy \"Xamsa\"", [[348, 1]], "uzlit", "badiiy-l"],
  ["A. Oripov \"Everest va ummon\"", [[349, 1]], "uzlit", "badiiy-l"],
  ["A. Oripov \"Umr manzillari\"", [[350, 2]], "uzlit", "badiiy-l"],
  ["A. Qahhor \"Anor\"", [[351, 1]], "uzlit", "badiiy-l"],
  ["A. Qahhor \"Muhabbat\"", [[352, 2]], "uzlit", "badiiy-l"],
  ["A. Qahhor \"O'tmishdan ertaklar\"", [[353, 1]], "kids", "badiiy-l"],
  ["A. Qodiriy \"Mehrobdan chayon\"", [[354, 4]], "uzlit", "badiiy-l"],
  ["A. Qodiriy \"O'tkan kunlar\"", [[355, 2]], "uzlit", "badiiy-l"],
  ["A. Qodiriy O'tkan kunlar", [[356, 1]], "uzlit", "badiiy-l"],
  ["A. Qorjovov \"Merosxo'r\"", [[357, 1]], "uzlit", "badiiy-l"],
  ["A. Yassaviy \"Devoni hikmat\"", [[358, 4]], "uzlit", "badiiy-l"],
  ["A.Chexov \"Semiz va orik\"", [[359, 1]], "world", "badiiy-l"],
  ["A.Chexov \"Semiz va oriq\"", [[360, 3]], "world", "badiiy-l"],
  ["A.Navoiy asarlarida falakkiyot sirlari", [[361, 1]], "uzlit", "badiiy-l"],
  ["A.Qodiriy \"O’tkan kunlar\"", [[362, 5]], "uzlit", "badiiy-l"],
  ["A.Qodiriy \"O'tkan kunlar\"", [[363, 1]], "uzlit", "badiiy-l"],
  ["A.Temur davrdoshlari", [[364, 2]], "uzlit", "badiiy-l"],
  ["Abadiyat qonuni", [[365, 5]], "science", "oquv"],
  ["Abdulhamid Cho'lpon “Qor qo’ynidaki lola”", [[366, 1]], "uzlit", "badiiy-l"],
  ["Abdulla Oripov Tanlangan asarlar", [[367, 2]], "uzlit", "badiiy-l"],
  ["Abdulla Qahhor \"O'tmishdan ertaklar\"", [[368, 1]], "kids", "badiiy-l"],
  ["Abdulla Qodiriy \"Mehrobdan chayon\"", [[369, 2]], "uzlit", "badiiy-l"],
  ["Abdulla Qodiriy \"O'tkan kunlar\"", [[370, 3]], "uzlit", "badiiy-l"],
  ["Abdulla Qodiriy kashfiyoti", [[371, 2]], "uzlit", "badiiy-l"],
  ["Adashganlar", [[372, 2]], "uzlit", "badiiy-l"],
  ["Adolat manzili", [[373, 5]], "uzlit", "badiiy-l"],
  ["Afg'on qiz", [[374, 1]], "uzlit", "badiiy-l"],
  ["Afsun", [[375, 2]], "uzlit", "badiiy-l"],
  ["Agata Kristi \"O'nta negr bolasi\"", [[376, 2]], "world", "badiiy-l"],
  ["Aka-uka Grim ertaklari \"Mittivoylar sovg'asi\"", [[377, 1]], "kids", "badiiy-l"],
  ["Aka-uka Grim ertaklari \"Uch ip yigiruvchi\"", [[378, 1]], "kids", "badiiy-l"],
  ["Aka-uka Grim ertaklari \"Yalqov to'qivchi\"", [[379, 1]], "kids", "badiiy-l"],
  ["Alamazon va uning piyodalari", [[380, 2]], "uzlit", "badiiy-l"],
  ["Alice’s Adventures in wonderland", [[381, 2]], "english", "ingliz"],
  ["Alisher Navoiy asarlarida falakiyot sirlari", [[382, 1]], "uzlit", "badiiy-l"],
  ["Alkimyogar (lotin)", [[383, 2]], "uzlit", "badiiy-l"],
  ["Alpomish Xalq og'zaki ijodi", [[384, 1]], "uzlit", "badiiy-l"],
  ["Alyorim qolur. Muhammad Yusuf", [[385, 3]], "uzlit", "badiiy-l"],
  ["Amerika fojeasi 1", [[386, 2]], "uzlit", "badiiy-l"],
  ["Amerika fojeasi 2", [[387, 2]], "uzlit", "badiiy-l"],
  ["Amir Temur G’arbiy Yevropa adiblari nigoxida", [[388, 10]], "society", "siyosiy"],
  ["Amir Temur sulolasi", [[389, 2]], "society", "siyosiy"],
  ["Amur Temur g'arbiy yevropa adiblari nigoxida", [[390, 2]], "society", "siyosiy"],
  ["Anna Karenina1-4", [[391, 1]], "uzlit", "badiiy-l"],
  ["Anna Karenina5-8", [[392, 1]], "uzlit", "badiiy-l"],
  ["Anor", [[393, 11]], "uzlit", "badiiy-l"],
  ["Anvar Obidjon", [[394, 1]], "uzlit", "badiiy-l"],
  ["Aql va Oltin", [[395, 1]], "uzlit", "badiiy-l"],
  ["Asal davolar xazinasi", [[396, 1]], "uzlit", "badiiy-l"],
  ["Asalari Mayaning sarguzashtlari", [[397, 1]], "uzlit", "badiiy-l"],
  ["Asirga tatigulik kun", [[398, 2]], "uzlit", "badiiy-l"],
  ["Askar bola", [[399, 4]], "uzlit", "badiiy-l"],
  ["Astronomiya va koinot", [[400, 2]], "science", "oquv"],
  ["Avliyo Sergey", [[401, 1]], "uzlit", "badiiy-l"],
  ["Ayolga qasida Saylanma (qayta nashr)", [[402, 2]], "uzlit", "badiiy-l"],
  ["Ayollar qamoqxonasiga maktublar", [[403, 1]], "uzlit", "badiiy-l"],
  ["Badiiy gimnastika sport pedagogik maxoratini oshorish", [[404, 3]], "science", "oquv"],
  ["Badminton", [[405, 3]], "science", "oquv"],
  ["Baliqlar olamiga sayohat", [[406, 3]], "science", "oquv"],
  ["Basketbol", [[407, 3]], "science", "oquv"],
  ["Baxouddin Naqishband", [[408, 2]], "uzlit", "badiiy-l"],
  ["Baxtini yo'qotgan go'zal Laylo", [[409, 2]], "uzlit", "badiiy-l"],
  ["Before Adam", [[410, 3]], "uzlit", "badiiy-l"],
  ["Bemor", [[411, 10]], "uzlit", "badiiy-l"],
  ["Bemor A.Qahhor", [[412, 5]], "uzlit", "badiiy-l"],
  ["Beva", [[413, 2]], "uzlit", "badiiy-l"],
  ["Bezovtalikdan qanday qutulib yashash mumkin", [[414, 1]], "uzlit", "badiiy-l"],
  ["Bilimli avlod - buyuk kelajakning, tadbirkor xalq- farovon", [[415, 4]], "science", "oquv"],
  ["Bir kuni Zulfiya opa bilan", [[416, 1]], "uzlit", "badiiy-l"],
  ["Bir vijdon uyg'onur", [[417, 5]], "uzlit", "badiiy-l"],
  ["Bir xumcha oltin", [[418, 1]], "uzlit", "badiiy-l"],
  ["Birovning haqqi", [[419, 2]], "uzlit", "badiiy-l"],
  ["Bobur yo'lbars", [[420, 2]], "uzlit", "badiiy-l"],
  ["Bobur. Yulduzli tunlar", [[421, 1]], "uzlit", "badiiy-l"],
  ["Boburnoma (lotin yumshoq)", [[422, 2]], "uzlit", "badiiy-l"],
  ["Bog' ko'cha bolalari", [[423, 4]], "kids", "badiiy-l"],
  ["Bog'bonning pushaymoni", [[424, 2]], "uzlit", "badiiy-l"],
  ["Boks", [[425, 3]], "science", "oquv"],
  ["Bola odobi bilan aziz", [[426, 1]], "science", "oquv"],
  ["Bolaga kitob bering", [[427, 4]], "science", "oquv"],
  ["Bolalar uchun ingliz tili (o’zbek tilida)", [[428, 2]], "kids", "oquv"],
  ["Bolalar uchun ingliz tili (rus tilida)", [[429, 2]], "kids", "oquv"],
  ["Bolalar uchun maqol, topishmoq, she'rlar", [[430, 1]], "kids", "oquv"],
  ["Bolalar uchun maqollar. Zarchechak", [[431, 1]], "kids", "oquv"],
  ["Bolalar uchun she’rlar Zarchechak", [[432, 3]], "kids", "oquv"],
  ["Bolalar uchun tez aytishlar Zarchechak", [[433, 2]], "kids", "oquv"],
  ["Bolalar uchun tez aytishlar. Zarchechak", [[434, 1]], "kids", "oquv"],
  ["Bolalar uchun topishmoqlar Zarchechak", [[435, 2]], "kids", "oquv"],
  ["Bolalar uchun topishmoqlar, she'rlar. Zarchechak", [[436, 1]], "kids", "oquv"],
  ["Bolalik xotiralarim", [[437, 2]], "uzlit", "badiiy-l"],
  ["Bu aziz dunyo", [[438, 3]], "uzlit", "badiiy-l"],
  ["Bunda bulbul kitob o'qiydi", [[439, 2]], "uzlit", "badiiy-l"],
  ["Buxoro hunarmandchiligi durdonalari", [[440, 1]], "uzlit", "badiiy-l"],
  ["Buyuk Turon Amiri yoxud aql va qilich. N.Qobul", [[441, 1]], "uzlit", "badiiy-l"],
  ["Buyuk yurt allomalari", [[442, 1]], "science", "oquv"],
  ["Ch. Aytmatov \"Askar bola\"", [[443, 1]], "world", "badiiy-l"],
  ["Ch. Aytmatov \"Oq kema\"", [[444, 3]], "world", "badiiy-l"],
  ["Ch. Aytmatov \"Oxirzamon nishonalari\"", [[445, 2]], "world", "badiiy-l"],
  ["Ch. Aytmatov \"Qissalar\"", [[446, 1]], "world", "badiiy-l"],
  ["Ch. Aytmatov \"Tog'lar qulayotgan zamon\"", [[447, 1]], "world", "badiiy-l"],
  ["Chingiz Aytmatov", [[448, 10]], "world", "badiiy-l"],
  ["Chol va dengiz", [[449, 5]], "uzlit", "badiiy-l"],
  ["Choynoma", [[450, 5]], "uzlit", "badiiy-l"],
  ["D. Defo R. \"Kruzoning hayoti va ajoyib sarguzashtlari\"", [[451, 1]], "world", "badiiy-l"],
  ["Dahshat A.Qahhor", [[452, 5]], "uzlit", "badiiy-l"],
  ["Devoniy Niyoziy", [[453, 2]], "uzlit", "badiiy-l"],
  ["Dialoglar va matnlar 200", [[454, 1]], "science", "oquv"],
  ["Dilkusho takrorlar", [[455, 1]], "science", "oquv"],
  ["Djon Ronald Ruel Tolkin \"Hobbit yoxud borib qaytish\"", [[456, 2]], "uzlit", "badiiy-l"],
  ["Domino", [[457, 2]], "science", "oquv"],
  ["Dundar Alp \"Sharqning eng buyuk hukmdori\"", [[458, 2]], "uzlit", "badiiy-l"],
  ["Dunyo Siyosat Jamiyat", [[459, 2]], "society", "siyosiy"],
  ["Dunyoning ishlari (lotin)", [[460, 1]], "uzlit", "badiiy-l"],
  ["Dunyoning ishlari.O'tkir Hoshimov", [[461, 3]], "uzlit", "badiiy-l"],
  ["Dyumchaxon", [[462, 11]], "uzlit", "badiiy-l"],
  ["E. Vohidov \"Mening yulduzim\"", [[463, 2]], "uzlit", "badiiy-l"],
  ["E. Vohidov \"O'zbegim\"", [[464, 4]], "uzlit", "badiiy-l"],
  ["E. Vohidov \"Sevgi shunday navbahorki\"", [[465, 4]], "uzlit", "badiiy-l"],
  ["E. Vohidov \"Tabassum\"", [[466, 2]], "uzlit", "badiiy-l"],
  ["E. Vohidov \"Vatan sog'inchi\"", [[467, 2]], "uzlit", "badiiy-l"],
  ["E. Xeminguey \"Chol va dengiz\"", [[468, 2]], "world", "badiiy-l"],
  ["Eng qadimgi hikmatlar", [[469, 1]], "science", "oquv"],
  ["English for businessmen 1-qism", [[470, 2]], "lang", "oquv"],
  ["English for businessmen 2-qism", [[471, 2]], "lang", "oquv"],
  ["English in topics", [[472, 4]], "lang", "oquv"],
  ["English-Russian-Uzbek dictionary", [[473, 4]], "lang", "oquv"],
  ["Erk", [[474, 8]], "uzlit", "badiiy-l"],
  ["Erkin Voxidov \"Vatan sog'inchi\"", [[475, 1]], "uzlit", "badiiy-l"],
  ["Eronu Turon nazmul-javoxiri", [[476, 2]], "science", "oquv"],
  ["Ertaklar yaxshilikka etaklar Kanizak …", [[477, 1]], "kids", "badiiy-l"],
  ["Ertaklar yaxshilikka etaklar. Bo'ri bilan …", [[478, 1]], "kids", "badiiy-l"],
  ["Ertaklar yaxshilikka etaklar. Qiq yolg'on", [[479, 1]], "kids", "badiiy-l"],
  ["Ertaklar yaxshilikka etaklar. Quyosh yerni …", [[480, 1]], "kids", "badiiy-l"],
  ["Ertaklar yaxshilikka etaklar. Susambil …", [[481, 1]], "kids", "badiiy-l"],
  ["Eski uydagi haykal", [[482, 1]], "uzlit", "badiiy-l"],
  ["Ey chexrasi tobonim Muqumiy, Furqat", [[483, 1]], "uzlit", "badiiy-l"],
  ["F. Dostoyevskiy \"Telba\"", [[484, 1]], "world", "badiiy-l"],
  ["F. Dostoyevskiy \"Xo'rlanganlar va xaqoratlanganlar\"", [[485, 2]], "world", "badiiy-l"],
  ["F.Ashrafxo'jayev \"Hazrati Zangi ota va A. Temur\"", [[486, 2]], "uzlit", "badiiy-l"],
  ["Farobiy \"Fozil odamlar shahri\"", [[487, 2]], "uzlit", "badiiy-l"],
  ["Fasoxat mulkining soxibkironi (Botirxon Akramov)", [[488, 2]], "uzlit", "badiiy-l"],
  ["Four Shakespeare Comedies", [[489, 1]], "english", "ingliz"],
  ["Four Shakespeare history plays", [[490, 2]], "english", "ingliz"],
  ["Funny English", [[491, 2]], "lang", "ingliz"],
  ["G'.G'ulom \"Shum bola\"", [[492, 4]], "uzlit", "badiiy-l"],
  ["G'aroyib taqdirlar", [[493, 2]], "uzlit", "badiiy-l"],
  ["Geraklning o’n ikki qahramonligi", [[494, 2]], "uzlit", "badiiy-l"],
  ["Gi De Mopasan \"To'y sovg'asi\"", [[495, 1]], "uzlit", "badiiy-l"],
  ["G'izoli g'azal", [[496, 5]], "uzlit", "badiiy-l"],
  ["Globallashuv sharoitida aqidaparastlik, mafkuraviy tahdidlarning oldini olish. M. Quronov", [[497, 3]], "society", "siyosiy"],
  ["Globallashuv: millatni asrash masuliyati", [[498, 1]], "society", "siyosiy"],
  ["Gorio ota", [[499, 2]], "uzlit", "badiiy-l"],
  ["Go'ro'g'lining tug'ilishi. Xalq og'zaki ijodi", [[500, 1]], "uzlit", "badiiy-l"],
  ["Grammatika (rus tili)", [[501, 2]], "lang", "oquv"],
  ["Gulliver’s travels", [[502, 3]], "english", "ingliz"],
  ["Gulora Raximova. Bekach Bekanchiyeva", [[503, 2]], "uzlit", "badiiy-l"],
  ["Gur qizi A.Korjonov", [[504, 1]], "uzlit", "badiiy-l"],
  ["G'urbatda g'arib", [[505, 5]], "uzlit", "badiiy-l"],
  ["H. Dadaboyev \"A. Temur davrdoshlari\"", [[506, 1]], "society", "siyosiy"],
  ["H. Dadaboyev \"Amir Temur davrdoshlari\"", [[507, 1]], "society", "siyosiy"],
  ["Hajviy hikoyalar", [[508, 2]], "science", "oquv"],
  ["Haqiqat jamoli", [[509, 1]], "uzlit", "badiiy-l"],
  ["Har kuningiz Navro'z bo'lsin. Q.Abdurahimov", [[510, 2]], "science", "oquv"],
  ["Harkimki vafo qilsa", [[511, 5]], "uzlit", "badiiy-l"],
  ["Hikoyalar va ibratli so'zlar", [[512, 3]], "uzlit", "badiiy-l"],
  ["Hind xalq eposi \"Kalila va Dimna\"", [[513, 1]], "uzlit", "badiiy-l"],
  ["Hukumdorning qarg'ishi", [[514, 2]], "uzlit", "badiiy-l"],
  ["Hunarli xor bo'lmasin", [[515, 2]], "uzlit", "badiiy-l"],
  ["Huquq falsafasining ilmiy-metodologik masalalari. Munira Qaxarova", [[516, 2]], "society", "siyosiy"],
  ["I. Usmonxo'jayev \"Taqdir o'yinlari\"", [[517, 1]], "uzlit", "badiiy-l"],
  ["Iblis saltanati 2", [[518, 2]], "uzlit", "badiiy-l"],
  ["Iblis saltanati 3", [[519, 2]], "uzlit", "badiiy-l"],
  ["Iblislar", [[520, 2]], "uzlit", "badiiy-l"],
  ["Ikki eshik orasi", [[521, 1]], "uzlit", "badiiy-l"],
  ["Ikki qissa", [[522, 2]], "uzlit", "badiiy-l"],
  ["Ingliz tili \"STARTING Engilish\", 2-sinf (mashq daftari)", [[523, 4]], "school", "mahalliy"],
  ["Ingliz tili fe’l zomonlari (mashk vatest javoblari) (K.Inogamova)", [[524, 4]], "lang", "oquv"],
  ["Inglizcha ashulalar va she’rlar", [[525, 2]], "science", "oquv"],
  ["Inglizcha ashulalar,she’rlar, maqollar, tez aytishlar ….", [[526, 2]], "science", "oquv"],
  ["Inglizcha-o'zbekcha-ruscha lug'at (qayta nashr)", [[527, 2]], "lang", "oquv"],
  ["Inglizcha-Ruscha-O'zbekcha rasmli lug'at", [[528, 8]], "lang", "oquv"],
  ["Ingliz-uzbek-rus rasmli lugat 3.Butaev", [[529, 2]], "science", "oquv"],
  ["Iqrornoma", [[530, 5]], "society", "siyosiy"],
  ["Irving Shou \"Yozgi ko'ylakdagi qizlar\"", [[531, 1]], "uzlit", "badiiy-l"],
  ["J. Rumiy \"Ichindagi ichindadur\"", [[532, 1]], "uzlit", "badiiy-l"],
  ["Jahon adabiyoti \"Odob axloq kitobi\"", [[533, 1]], "science", "oquv"],
  ["Jaloliddin Rumiy", [[534, 1]], "uzlit", "badiiy-l"],
  ["Jamoling Jilvasi", [[535, 5]], "uzlit", "badiiy-l"],
  ["Jannati odamlar", [[536, 2]], "uzlit", "badiiy-l"],
  ["Jarima batalyoni", [[537, 1]], "uzlit", "badiiy-l"],
  ["Jasur qiz", [[538, 2]], "uzlit", "badiiy-l"],
  ["Jaxon mamlakatlari", [[539, 1]], "science", "oquv"],
  ["Jaxon tarixi eng yangi davr 1918-1945 yil, 3 qism", [[540, 2]], "history", "oquv"],
  ["Jaxon tarixi qadimgi sharq", [[541, 2]], "history", "oquv"],
  ["Jaxon tarixi yangi davr XV1-XVIII asrlar, 1-qism (Shuxrat Ergashev)", [[542, 2]], "history", "oquv"],
  ["Jaxon tarixidagi sulola va davlatlar 3-kitob", [[543, 3]], "history", "oquv"],
  ["Jaxon xalk ertaklari (kattik1)", [[544, 2]], "kids", "badiiy-l"],
  ["Jek London Shimol hikoyalari", [[545, 1]], "world", "badiiy-l"],
  ["Jenni Gerxard", [[546, 2]], "uzlit", "badiiy-l"],
  ["Jirafa nechun xafa", [[547, 2]], "uzlit", "badiiy-l"],
  ["Jodugar va malika", [[548, 3]], "uzlit", "badiiy-l"],
  ["Jonivorlar sarguzashtlari Uzb xalk ertaklari", [[549, 2]], "kids", "badiiy-l"],
  ["K. Sindarov \"Amirlikning oltin taxti izidan\"", [[550, 1]], "uzlit", "badiiy-l"],
  ["Kalila va Dimna", [[551, 2]], "uzlit", "badiiy-l"],
  ["Kapalaklar olamiga sayohat", [[552, 2]], "science", "oquv"],
  ["Kaykovus \"Qobusnoma\"", [[553, 2]], "uzlit", "badiiy-l"],
  ["Kichik durdonalar", [[554, 4]], "science", "oquv"],
  ["Kichkina Yanko", [[555, 3]], "uzlit", "badiiy-l"],
  ["Kimyo olamiga sayoxat", [[556, 2]], "science", "oquv"],
  ["Kimyo oliy o'quv yurtlariga kiruvchi abiturientlar uchun", [[557, 2]], "science", "oquv"],
  ["Kimyodan namunaviy testlar", [[558, 2]], "science", "oquv"],
  ["Kipling \"Maugli\"", [[559, 1]], "uzlit", "badiiy-l"],
  ["Ko'chadan kelgan bola", [[560, 2]], "uzlit", "badiiy-l"],
  ["Koinot himoyachisi", [[561, 1]], "uzlit", "badiiy-l"],
  ["Komillik istagi", [[562, 1]], "science", "oquv"],
  ["Ko'rinmas odam", [[563, 2]], "uzlit", "badiiy-l"],
  ["Ko'xna dunyo", [[564, 1]], "uzlit", "badiiy-l"],
  ["Kumush lagan savdogari", [[565, 5]], "uzlit", "badiiy-l"],
  ["Kumush yog'dular", [[566, 1]], "uzlit", "badiiy-l"],
  ["Kunchiqar mamlakat hikoyalari", [[567, 20]], "uzlit", "badiiy-l"],
  ["Kutilmagan voqea", [[568, 1]], "uzlit", "badiiy-l"],
  ["L. Tolstoy \"Tirilish\"", [[569, 2]], "world", "badiiy-l"],
  ["Lanati maxluk", [[570, 2]], "uzlit", "badiiy-l"],
  ["Lev Tolstoy “Baldan so’ng”", [[571, 1]], "world", "badiiy-l"],
  ["Lobo", [[572, 3]], "uzlit", "badiiy-l"],
  ["Lug’at ingliz-rus tili", [[573, 2]], "uzlit", "badiiy-l"],
  ["Lyusen Keren \"A.Temur saltanati\"", [[574, 2]], "uzlit", "badiiy-l"],
  ["M. Ali \"Jahongir Mirzo\"", [[575, 2]], "uzlit", "badiiy-l"],
  ["M. Ali \"Sarbadorlar\"", [[576, 2]], "uzlit", "badiiy-l"],
  ["M. Ali \"Shohruh Mirzo\"", [[577, 2]], "uzlit", "badiiy-l"],
  ["M. Ali \"Umarshayx Mirzo\"", [[578, 1]], "uzlit", "badiiy-l"],
  ["M. Norbekov \"Million tekin maslahat topish yo'li\"", [[579, 1]], "uzlit", "badiiy-l"],
  ["M. Yusuf \"Aytilmagan qo'shiqlarim\"", [[580, 2]], "uzlit", "badiiy-l"],
  ["M. Yusuf \"Bevafo ko'p akan\"", [[581, 4]], "uzlit", "badiiy-l"],
  ["M. Yusuf \"Saylanma\"", [[582, 2]], "uzlit", "badiiy-l"],
  ["M.Yusuf \"Xalq bo'l elim\"", [[583, 2]], "uzlit", "badiiy-l"],
  ["Majoz va haqiqat", [[584, 2]], "science", "oquv"],
  ["Ma'naviy dunyoqarash va yoshlar tarbiyasi. Irgash Daminov", [[585, 2]], "uzlit", "badiiy-l"],
  ["Ma'naviyat-odam va olam xaloskori. Narzulla Jo'rayev", [[586, 3]], "science", "oquv"],
  ["Mansab pilla poyasi", [[587, 1]], "science", "oquv"],
  ["Ma'rifat texnologiyasi. Mahmudjon Quronov", [[588, 2]], "science", "oquv"],
  ["Marsel Brian \"Men kim Sohiqbqiron Jahongir Temur\"", [[589, 2]], "uzlit", "badiiy-l"],
  ["Masallar", [[590, 2]], "science", "oquv"],
  ["Mashrab (tarix va shaxs), Zamira Isxokova", [[591, 2]], "history", "badiiy-l"],
  ["Matematika analizidan misol va masalalar", [[592, 2]], "science", "oquv"],
  ["Matematika S.Burxonov", [[593, 3]], "school", "mahalliy"],
  ["Matonat madhiyasi", [[594, 3]], "science", "oquv"],
  ["Matyoqub Qo’shjonov", [[595, 2]], "uzlit", "badiiy-l"],
  ["Maugli", [[596, 9]], "kids", "badiiy-l"],
  ["MAUGLI (lotin)", [[597, 2]], "uzlit", "badiiy-l"],
  ["Maxtumquli \"Davron topilmas\"", [[598, 3]], "uzlit", "badiiy-l"],
  ["Maxtumquli (tarix va shaxs) (O'zbekcha)", [[599, 2]], "history", "badiiy-l"],
  ["Maxtumqulinoma (O.Yagmur)", [[600, 2]], "uzlit", "badiiy-l"],
  ["Mehrobdan chayon", [[601, 7]], "uzlit", "badiiy-l"],
  ["Merosxo'r", [[602, 1]], "uzlit", "badiiy-l"],
  ["Mexrigiyox (uzbek xalq ertaklari) Ergash Ochilov", [[603, 1]], "kids", "badiiy-l"],
  ["Milliy taraqqiyot yulimizni qat’iyat bilan davom ettirib,", [[604, 2]], "society", "siyosiy"],
  ["Ming bir jon. Abdulla Qahhor", [[605, 3]], "uzlit", "badiiy-l"],
  ["Mir Alisher Navoiy", [[606, 2]], "uzlit", "badiiy-l"],
  ["Mirmuhsin \"Me'mor\"", [[607, 2]], "uzlit", "badiiy-l"],
  ["Moviy qo'shiq", [[608, 1]], "uzlit", "badiiy-l"],
  ["Muallaq minora", [[609, 3]], "uzlit", "badiiy-l"],
  ["Muhammad Ali \"Umarshayx Mirzo\"", [[610, 1]], "uzlit", "badiiy-l"],
  ["Mungli ko'zlar. X.To'xtaboyev", [[611, 1]], "uzlit", "badiiy-l"],
  ["Mungli kuzlar", [[612, 2]], "uzlit", "badiiy-l"],
  ["Mushkin koshining xay’ati (E.Ochilov)", [[613, 2]], "uzlit", "badiiy-l"],
  ["Muxammad Yusuf \"Alyorim qolur\"", [[614, 1]], "uzlit", "badiiy-l"],
  ["Muxammad Yusuf \"Aytilmagan qo'shiqlar\"", [[615, 1]], "uzlit", "badiiy-l"],
  ["Muxammad Yusuf \"Xalima enam allalari'", [[616, 5]], "uzlit", "badiiy-l"],
  ["N. Hoshimov \"Kelgindi\"", [[617, 1]], "uzlit", "badiiy-l"],
  ["N. Hoshimov \"Qora yostiq\"", [[618, 1]], "uzlit", "badiiy-l"],
  ["N. Mallayev \"Buyuk shoir va mutaffakir\"", [[619, 1]], "uzlit", "badiiy-l"],
  ["Nabiramga maktublar", [[620, 2]], "uzlit", "badiiy-l"],
  ["Nafosat falsafasi Estetika A.Sherov", [[621, 2]], "lang", "oquv"],
  ["Namoz polvon", [[622, 5]], "uzlit", "badiiy-l"],
  ["Navoiy g'azaliyoti talqinlari", [[623, 1]], "uzlit", "badiiy-l"],
  ["Navoiy lirikasi (Abdukodir Xayitmetov)", [[624, 1]], "uzlit", "badiiy-l"],
  ["Navoiy romoni", [[625, 7]], "uzlit", "badiiy-l"],
  ["Navoiy suhbatlari", [[626, 1]], "uzlit", "badiiy-l"],
  ["Navoiy suxbatlari", [[627, 1]], "uzlit", "badiiy-l"],
  ["Navoiy suxbatlari 200", [[628, 1]], "uzlit", "badiiy-l"],
  ["Nemis mutafakkirlarining xikmatlari (uzb/nemis)", [[629, 1]], "science", "oquv"],
  ["Nido", [[630, 9]], "uzlit", "badiiy-l"],
  ["Nikoxsiz taqilgan uzuk", [[631, 1]], "uzlit", "badiiy-l"],
  ["Niyati ulug' halqning - ishi ham ulug', hayoti yorug' va kelajagi", [[632, 3]], "science", "oquv"],
  ["Nomi chiqmagan xotin (lotin, qayta nashr)", [[633, 2]], "uzlit", "badiiy-l"],
  ["Nurali Qobul \"7 iqlim xoqoni\"", [[634, 2]], "uzlit", "badiiy-l"],
  ["Nurali Qobul \"Arosat va farosat\"", [[635, 2]], "uzlit", "badiiy-l"],
  ["Nurali Qobul \"Buyuk Turon amiri yoxud aql va qilich\"", [[636, 1]], "uzlit", "badiiy-l"],
  ["Nurali Qobul \"Chingizxonning oltin taxti\"", [[637, 1]], "uzlit", "badiiy-l"],
  ["Nurali Qobul \"Jon va shon talvasasi\"", [[638, 2]], "uzlit", "badiiy-l"],
  ["Nurali Qobul \"Qismat qilichi\"", [[639, 2]], "uzlit", "badiiy-l"],
  ["Nurali Qobul \"Saltanat tulpori\"", [[640, 2]], "uzlit", "badiiy-l"],
  ["Nurali Qobul \"Sultonning so'nggi kuni yoxud Amir temur sohibqiron va To'xtamishxon\"", [[641, 1]], "uzlit", "badiiy-l"],
  ["Nurali Qobul \"Temuriylar 8-qism\"", [[642, 2]], "uzlit", "badiiy-l"],
  ["Nurali Qobul \"Temuriylar. \"Jahon mulkining Sultoni yohud Fotih Temur va Yildirim Boyazid", [[643, 2]], "uzlit", "badiiy-l"],
  ["Nurli mangulik (Abdukaxxor Ibroximov)", [[644, 4]], "uzlit", "badiiy-l"],
  ["Nursulton Nazarboev", [[645, 2]], "science", "oquv"],
  ["O' rta asr Tarixiy shaxslari", [[646, 3]], "society", "siyosiy"],
  ["O'. Genri \"Ishbilarmon kishilar\"", [[647, 1]], "uzlit", "badiiy-l"],
  ["O'. Hoshimov \"Dunyoning ishlari\"", [[648, 5]], "uzlit", "badiiy-l"],
  ["O'. Hoshimov \"Ikki eshik orasi\"", [[649, 1]], "uzlit", "badiiy-l"],
  ["O'. Hoshimov \"Tushda kechgan umrlar\"", [[650, 2]], "uzlit", "badiiy-l"],
  ["O'. Usmonov \"Girdob\"", [[651, 1]], "uzlit", "badiiy-l"],
  ["O'.Hoshimov \"Daftar hoshiyasidagi bitiklar\"", [[652, 3]], "uzlit", "badiiy-l"],
  ["O'.Umarbekov \"Odam bo'lish qiyin\"", [[653, 2]], "uzlit", "badiiy-l"],
  ["Odam o'g'rilari", [[654, 1]], "uzlit", "badiiy-l"],
  ["Odatnoma 2-kitob", [[655, 1]], "school", "mahalliy"],
  ["Oila ensiklopediyasi", [[656, 1]], "science", "oquv"],
  ["Oila va jamiyat yoxud mikrojamiyat va makrooila. Sultonmurod Olim", [[657, 2]], "science", "oquv"],
  ["Olimjonning sarguzashtlari", [[658, 8]], "uzlit", "badiiy-l"],
  ["Olovli guldasta", [[659, 1]], "uzlit", "badiiy-l"],
  ["Oltin baliq", [[660, 4]], "uzlit", "badiiy-l"],
  ["Oltin baliq 200", [[661, 1]], "uzlit", "badiiy-l"],
  ["Oltin kalit. Burotino", [[662, 2], [663, 1]], "uzlit", "badiiy-l"],
  ["Oltin sochli yigit", [[664, 2]], "uzlit", "badiiy-l"],
  ["Ommaviy madaniyat va ma'naviy tarbiya. Abdurahim Erkayev", [[665, 2]], "science", "oquv"],
  ["O'n ikki yo'lovchi", [[666, 5]], "uzlit", "badiiy-l"],
  ["Ona bo'rining xiylasi", [[667, 2]], "uzlit", "badiiy-l"],
  ["Onore de Balzak \"Gorio ota\"", [[668, 2]], "world", "badiiy-l"],
  ["O'nta negr bolasi", [[669, 3]], "uzlit", "badiiy-l"],
  ["Oq kema", [[670, 3]], "uzlit", "badiiy-l"],
  ["Oq tepalik ug'ri", [[671, 1]], "uzlit", "badiiy-l"],
  ["Oqshom ertaklari 16", [[672, 10]], "kids", "badiiy-l"],
  ["Oqshom ertaklari 4", [[673, 10]], "kids", "badiiy-l"],
  ["Orta qolgan yo'l", [[674, 1]], "uzlit", "badiiy-l"],
  ["O'simliklar olamiga sayohat", [[675, 1]], "science", "oquv"],
  ["Osmon ko'kmi zangori", [[676, 2]], "uzlit", "badiiy-l"],
  ["Osmon ostidagi sir", [[677, 2]], "uzlit", "badiiy-l"],
  ["Ot kishnagan oqshom", [[678, 2]], "uzlit", "badiiy-l"],
  ["O'tgan kunlar (lotin)", [[679, 1]], "uzlit", "badiiy-l"],
  ["O'tkir zehnlilar kitobi 1", [[680, 2]], "science", "oquv"],
  ["O'tkir zehnlilar kitobi 3", [[681, 2]], "science", "oquv"],
  ["O'tkir zehnlilar kitobi 4", [[682, 2]], "science", "oquv"],
  ["Oxunjon Safarov \"To'y muborak yor yor\"", [[683, 2]], "uzlit", "badiiy-l"],
  ["Oybek \"Bolalik\"", [[684, 1]], "uzlit", "badiiy-l"],
  ["Oybek \"Navoiy\"", [[685, 3]], "uzlit", "badiiy-l"],
  ["Oybek \"Qutlug' qon\"", [[686, 2]], "uzlit", "badiiy-l"],
  ["Oyning oltin o'rog'i (lotin, qayta nashr)", [[687, 2]], "uzlit", "badiiy-l"],
  ["O'zbechka", [[688, 2]], "uzlit", "badiiy-l"],
  ["O'zbegim", [[689, 2]], "uzlit", "badiiy-l"],
  ["O'zbek adabiyotshunosligining ikki malikasi", [[690, 2]], "uzlit", "badiiy-l"],
  ["O'zbek geografiya fani fidoiylari", [[691, 2]], "science", "oquv"],
  ["O'zbek mumtoz adabiyotidan \"Mashrab g'azallari\"", [[692, 3]], "uzlit", "badiiy-l"],
  ["O'zbek xalk ertaklari Aql va boylik", [[693, 3]], "kids", "badiiy-l"],
  ["O'zbek xalk ertaklari Dehqon va Ayiq", [[694, 3]], "kids", "badiiy-l"],
  ["O'zbek xalk ertaklari Egri bilan to'gri", [[695, 3]], "kids", "badiiy-l"],
  ["O'zbek xalk ertaklari Moxir usta", [[696, 3]], "kids", "badiiy-l"],
  ["O'zbek xalk ertaklari Muqbil tosh otar", [[697, 3]], "kids", "badiiy-l"],
  ["O'zbek xalk ertaklari Non va tilla", [[698, 3]], "kids", "badiiy-l"],
  ["O'zbek xalq ertaklari. Aql va boylik", [[699, 3]], "kids", "badiiy-l"],
  ["O'zbek xalq ertaklari. Dehqon va Ayiq", [[700, 3]], "kids", "badiiy-l"],
  ["O'zbek xalq ertaklari. Egri bilan to'g'ri", [[701, 3]], "kids", "badiiy-l"],
  ["O'zbek xalq ertaklari. Irkit Ayiqcha", [[702, 1]], "kids", "badiiy-l"],
  ["O'zbek xalq ertaklari. Moxir usta", [[703, 3]], "kids", "badiiy-l"],
  ["O'zbek xalq ertaklari. Muqbil tosh otar", [[704, 3]], "kids", "badiiy-l"],
  ["O'zbek xalq ertaklari. Non va tilla", [[705, 3]], "kids", "badiiy-l"],
  ["O'zbek xalq ertaklari. Sunbil bilan Gul", [[706, 1]], "kids", "badiiy-l"],
  ["O'zbekistonda saylov tizimi va uni tashkil qilish mexanizmlari. D. Habibullayeva", [[707, 2]], "society", "siyosiy"],
  ["O'zbekistonning yovvoyi manzarali o'simliklari", [[708, 2]], "science", "oquv"],
  ["Ozod Sharafiddinov", [[709, 2]], "uzlit", "badiiy-l"],
  ["P. Mo'min \"Bo'ladigan bolalar\"", [[710, 1]], "kids", "badiiy-l"],
  ["P. Qodirov \"Avlodlar dovoni\"", [[711, 3]], "uzlit", "badiiy-l"],
  ["P. Qodirov \"Uch ildiz\"", [[712, 2]], "uzlit", "badiiy-l"],
  ["P. Qodirov \"Yulduzli tunlar\"", [[713, 2]], "uzlit", "badiiy-l"],
  ["P.Qodirov \"Yulduzli tunlar\"", [[714, 4]], "uzlit", "badiiy-l"],
  ["Paralimpiya harakati", [[715, 3]], "science", "oquv"],
  ["Paulo Koelo \"Alkimyogar\"", [[716, 2]], "world", "badiiy-l"],
  ["Paxlavon Maxmud Puryorvaliy", [[717, 2]], "uzlit", "badiiy-l"],
  ["Pinokioning boshidan kechirganlari", [[718, 3]], "uzlit", "badiiy-l"],
  ["Pinokkioning sarguzashtlari", [[719, 2]], "uzlit", "badiiy-l"],
  ["Poyon Ravshanov \"A.Temur sulolasi\"", [[720, 4]], "uzlit", "badiiy-l"],
  ["Qadimgi Rim va Atilla", [[721, 3]], "uzlit", "badiiy-l"],
  ["Qaldirg'och", [[722, 3]], "uzlit", "badiiy-l"],
  ["Qaqnus parvozi", [[723, 2]], "uzlit", "badiiy-l"],
  ["Qarog'imda gullaydi VATAN (Axtamkuli)", [[724, 2]], "uzlit", "badiiy-l"],
  ["Qasos alangasida", [[725, 1]], "uzlit", "badiiy-l"],
  ["Qaxramon", [[726, 2]], "uzlit", "badiiy-l"],
  ["Qaylardasan bolaligim. X.To'xtaboyev", [[727, 1]], "uzlit", "badiiy-l"],
  ["Qaysar qizning quyilishi", [[728, 4]], "uzlit", "badiiy-l"],
  ["Qayta tug'ilgan bola", [[729, 2]], "uzlit", "badiiy-l"],
  ["Qilich botir", [[730, 1]], "uzlit", "badiiy-l"],
  ["Qiz bolaga tosh otmang. X.To'xtaboyev", [[731, 1]], "uzlit", "badiiy-l"],
  ["Qobusnoma. Kaykovus", [[732, 1]], "uzlit", "badiiy-l"],
  ["Qo'lga tushmas qasoskor", [[733, 5]], "uzlit", "badiiy-l"],
  ["Qo'noq", [[734, 2]], "uzlit", "badiiy-l"],
  ["Qor malikasi", [[735, 11]], "uzlit", "badiiy-l"],
  ["Qora ko'zlar", [[736, 5]], "uzlit", "badiiy-l"],
  ["Qora libosli kelinchak", [[737, 1]], "uzlit", "badiiy-l"],
  ["Qora shaxzoda", [[738, 1]], "uzlit", "badiiy-l"],
  ["Qoshinga tekizmagin qalamni", [[739, 3]], "uzlit", "badiiy-l"],
  ["Qoshinga tekizmagin qalamni 200", [[740, 1]], "uzlit", "badiiy-l"],
  ["Qulayotgan tog'lar (Mangu qayliq)", [[741, 1]], "uzlit", "badiiy-l"],
  ["Qushlar dunyosiga sayohat", [[742, 1]], "science", "oquv"],
  ["Qushlar dunyosiga sayoxat", [[743, 1]], "science", "oquv"],
  ["R. Jabborov \"Qasos alangasida\"", [[744, 1]], "uzlit", "badiiy-l"],
  ["R. L. Stivenson \"Xazinalar oroli\"", [[745, 1]], "uzlit", "badiiy-l"],
  ["R. Tagor \"Nur va soyalar\"", [[746, 2]], "uzlit", "badiiy-l"],
  ["Ramzlar silsilasi (lotin, qayta nashr)", [[747, 1]], "science", "oquv"],
  ["Rashod Nuri Guntegin \"Choli qushi\"", [[748, 3]], "uzlit", "badiiy-l"],
  ["Respublika ma'naviyat va ma'rifat kengashi. Minhojiddin Mirzo", [[749, 2]], "society", "siyosiy"],
  ["Robert Grin \"Tarix saboqlari va hayot strategiyalari\"", [[750, 2]], "history", "badiiy-l"],
  ["Robin Hood", [[751, 3]], "uzlit", "badiiy-l"],
  ["Robinson Crusoe", [[752, 5]], "uzlit", "badiiy-l"],
  ["Robinzon kruzo", [[753, 2]], "uzlit", "badiiy-l"],
  ["Royal kazinosi", [[754, 2]], "uzlit", "badiiy-l"],
  ["Rus tili", [[755, 2]], "school", "mahalliy"],
  ["Rus tilini o’rganishning eng samarali usullari", [[756, 2]], "lang", "oquv"],
  ["Ruxlar isyoni", [[757, 4]], "uzlit", "badiiy-l"],
  ["S. Ahmad \"Qorako'z Majnun\"", [[758, 2]], "uzlit", "badiiy-l"],
  ["Sa'diy \"Bo'ston\"", [[759, 2], [1048, 1]], "uzlit", "badiiy-l"],
  ["Sahrodagi muhabbat", [[760, 2]], "uzlit", "badiiy-l"],
  ["Samarkand yoxud zulmatda yukolgan ziyoni izlab... (kiril, yangi)", [[761, 1]], "uzlit", "badiiy-l"],
  ["Sariq devning o'limi. Xudoyberdi To'xtaboyev", [[762, 3]], "uzlit", "badiiy-l"],
  ["Sarvqomat Dilbarim", [[763, 2]], "uzlit", "badiiy-l"],
  ["Savdogar va qaroqchilar", [[764, 3]], "uzlit", "badiiy-l"],
  ["Saylanma M.Yusuf", [[765, 2]], "uzlit", "badiiy-l"],
  ["Sayyoramiz mo’jizalari", [[766, 2]], "uzlit", "badiiy-l"],
  ["Sexirgar bilan bola", [[767, 1]], "uzlit", "badiiy-l"],
  ["Sexirli bog'", [[768, 5]], "uzlit", "badiiy-l"],
  ["Sh. Isaxonova \"Sulton Jaloladdin Manguberdi\"", [[769, 1]], "uzlit", "badiiy-l"],
  ["Sh. Isaxonova \"Sulton JaloladdinManguberdi yoxud Chingizxon tuzog'iga tushgan malika\"", [[770, 2]], "uzlit", "badiiy-l"],
  ["Sh. Mirziyoyev \"Buyuk kelajagimizmi mard va olijanob xalqimiz bilan birga quramiz\"", [[771, 2]], "society", "siyosiy"],
  ["Sh. Mirziyoyev \"Xalqimizning roziligi bizning faoliyatimizga berilgan eng oliy bahodir\"", [[772, 2]], "society", "siyosiy"],
  ["Sh. Qurbon \"E.Vohidov saboqlari\"", [[773, 2]], "uzlit", "badiiy-l"],
  ["Sharifa Salimova \"To'maris\"", [[774, 2]], "uzlit", "badiiy-l"],
  ["Sharkona tarbiya 1", [[775, 1]], "science", "oquv"],
  ["Sharkona tarbiya 2", [[776, 1]], "science", "oquv"],
  ["Sharkona tarbiya 3", [[777, 1]], "science", "oquv"],
  ["Sharq renessansi davri allomalari va mutafakkirlari asarlarining ilmiy-falsafiy va badiiy-lingvistik tadqiqi. A. Mavrulov", [[778, 2]], "society", "siyosiy"],
  ["Sharqning eng buyuk hukumdori", [[779, 2]], "society", "siyosiy"],
  ["Sharqona tarbiya 1", [[780, 1]], "science", "oquv"],
  ["Sharqona tarbiya 2", [[781, 1]], "science", "oquv"],
  ["Sharqona tarbiya 3", [[782, 1]], "science", "oquv"],
  ["Shaytonvachchaning nayranglari 1", [[783, 2]], "uzlit", "badiiy-l"],
  ["Shaytonvachchaning nayranglari 2", [[784, 2]], "uzlit", "badiiy-l"],
  ["Shaytonvachchaning nayranglari 3", [[785, 2]], "uzlit", "badiiy-l"],
  ["Shaytonvachchaning nayranglari 4", [[786, 2]], "uzlit", "badiiy-l"],
  ["Shayx Najmiddin Kubro (3.Isxakova)", [[787, 2]], "uzlit", "badiiy-l"],
  ["She’rlar bolalar uchun. Zarchechak", [[788, 1]], "kids", "oquv"],
  ["Sherlock Holmes", [[789, 3]], "english", "badiiy-l"],
  ["Sherlok Xolms haqidagi hikoyalar", [[790, 1]], "uzlit", "badiiy-l"],
  ["Shoir sevgisi", [[791, 8]], "uzlit", "badiiy-l"],
  ["Shox", [[792, 1]], "uzlit", "badiiy-l"],
  ["Shuhrat \"Oltin zanglamas\"", [[793, 2]], "uzlit", "badiiy-l"],
  ["Shukur Jabbor \"Shum bola yoki qoravoyning yangi sarguzashtlari\"", [[794, 3]], "uzlit", "badiiy-l"],
  ["Shum bolaning nabiralari", [[795, 16]], "uzlit", "badiiy-l"],
  ["Shuxrat vasvasasi", [[796, 1]], "uzlit", "badiiy-l"],
  ["Sinfdan tashqari o'qish 3", [[797, 2]], "school", "mahalliy"],
  ["Sinfdan tashqari o'qish kitobi 3", [[798, 1]], "school", "mahalliy"],
  ["Sinfdan tashqari o'qish kitobi 4", [[799, 1]], "school", "mahalliy"],
  ["Siz notiq bo'lmoqchimisiz?", [[800, 2]], "science", "oquv"],
  ["Sog'lom farzand-oila quvonchi (lotin)", [[801, 6]], "science", "oquv"],
  ["Sohibqironni anglash-o'zlikni anglash", [[802, 3]], "science", "oquv"],
  ["So'nggi iltijo (Yusuf Fayzullo)", [[803, 2]], "uzlit", "badiiy-l"],
  ["So'ngi nido (uzb/kiril)", [[804, 2]], "uzlit", "badiiy-l"],
  ["Soyabon", [[805, 1]], "uzlit", "badiiy-l"],
  ["So'z san'ati so'zligi E.Isokov", [[806, 2]], "science", "oquv"],
  ["Sport va milliy o'yinlar (futbol)", [[807, 3]], "science", "oquv"],
  ["Sportda ilmiy tadqiqotlar", [[808, 3]], "science", "oquv"],
  ["STARTING Engilish, 2-sinf (o'qituvchilar uchun uquv qo'llanma), 1-kitob (K.Inagamova)", [[809, 2]], "school", "oquv"],
  ["STARTING Engilish, 3-sinf (K.Inagamova)", [[810, 2]], "school", "oquv"],
  ["Stol tennis o'yiniga dastlabki o'rgatish usullari", [[811, 3]], "science", "oquv"],
  ["Sufi Olloxyor", [[812, 2]], "uzlit", "badiiy-l"],
  ["Suiqasd", [[813, 3]], "uzlit", "badiiy-l"],
  ["Sulaymon Bokirg'oniy (Xakim ota) (U.Embergenov)", [[814, 1]], "uzlit", "badiiy-l"],
  ["Sulton Jaloliddin Mangu berdi", [[815, 2]], "uzlit", "badiiy-l"],
  ["Sulton Jaloliddin Mangu berdi yoxud Chingizxon tuzog'iga tushgan malika. Sh.Isaxonova", [[816, 1]], "uzlit", "badiiy-l"],
  ["Sunbil bilan Gul", [[817, 2]], "uzlit", "badiiy-l"],
  ["Suv osti malikasi", [[818, 1]], "uzlit", "badiiy-l"],
  ["T. Malik \"Iblis devori\"", [[819, 1]], "uzlit", "badiiy-l"],
  ["T. Malik \"Kuyov to'ra ,sizga aytar so'zim bor\"", [[820, 1]], "uzlit", "badiiy-l"],
  ["T. Masutov \"Qil ustidagi qismat\"", [[821, 1]], "uzlit", "badiiy-l"],
  ["T. Murod \"Yulduzlar mangu yonadi\"", [[822, 1]], "uzlit", "badiiy-l"],
  ["T. Sodiqova \"Ayolga qasida\"", [[823, 1]], "uzlit", "badiiy-l"],
  ["Tabobat ummonidan tomchilar (Shaxobiy)", [[824, 1]], "uzlit", "badiiy-l"],
  ["Tafakkur kemasi", [[825, 5]], "uzlit", "badiiy-l"],
  ["Talvasa", [[826, 2]], "uzlit", "badiiy-l"],
  ["Taqdir o'yinlari yohud ko'rgan kechirganlarim", [[827, 1]], "uzlit", "badiiy-l"],
  ["Taqdirdan qochib bo'lmas", [[828, 2]], "uzlit", "badiiy-l"],
  ["Tavba", [[829, 2]], "uzlit", "badiiy-l"],
  ["Telba kelinning kundaligi", [[830, 2]], "uzlit", "badiiy-l"],
  ["Temur tuzuklari", [[831, 5]], "uzlit", "badiiy-l"],
  ["Temur tuzuklari (O'zbekiston)", [[832, 2]], "uzlit", "badiiy-l"],
  ["Teng tengi bilan baxtlidir", [[833, 2]], "uzlit", "badiiy-l"],
  ["Termiziylarning ilmiy tafakkuri", [[834, 2]], "science", "oquv"],
  ["The Advantures of Tom Sawyer", [[835, 5]], "english", "ingliz"],
  ["The little prince", [[836, 5]], "english", "ingliz"],
  ["The lost world", [[837, 5]], "english", "ingliz"],
  ["The old man and the sea", [[838, 3]], "english", "ingliz"],
  ["The three Musketeers", [[839, 3]], "english", "ingliz"],
  ["The time machine", [[840, 5]], "english", "ingliz"],
  ["Tibbiy kimyo, 1-kism (lotin)", [[841, 2]], "science", "oquv"],
  ["Tilga kirgan balik", [[842, 1]], "uzlit", "badiiy-l"],
  ["Tilga kirgan baliq", [[843, 1]], "uzlit", "badiiy-l"],
  ["Tohir Malik \"Sohilsiz dengiz\"", [[844, 2]], "uzlit", "badiiy-l"],
  ["Tohir Malik \"So'nggi o'q\"", [[845, 1]], "uzlit", "badiiy-l"],
  ["Tohir Malik \"Teskari ko'zlar\"", [[846, 2]], "uzlit", "badiiy-l"],
  ["Tom Soyerning boshidan kechirganlari", [[847, 2]], "uzlit", "badiiy-l"],
  ["Tong otmoqda", [[848, 1]], "uzlit", "badiiy-l"],
  ["Topishmoklar/зaгaдkи", [[849, 5]], "science", "oquv"],
  ["Topishmoqlar M.Ahmedov", [[850, 8]], "science", "oquv"],
  ["Toptalgan gulbadan", [[851, 3]], "uzlit", "badiiy-l"],
  ["To'qqiz hoqon saltanati", [[852, 1]], "uzlit", "badiiy-l"],
  ["Toshbaqaning uyi", [[853, 2]], "uzlit", "badiiy-l"],
  ["To'y arafasida", [[854, 2]], "uzlit", "badiiy-l"],
  ["Treasure island", [[855, 5]], "english", "ingliz"],
  ["Tulkinchaning sarguzatshlari (ertak-qissa, qayta nashr)", [[856, 2]], "kids", "badiiy-l"],
  ["Tulkivoyning sarguzashtlari", [[857, 1]], "uzlit", "badiiy-l"],
  ["Turkiston: Rossiya Turkiston, Kukon, Buxoro vaGuljaga", [[858, 2]], "society", "siyosiy"],
  ["Turkman xalk donishmandligi (yangi nashr)", [[859, 1]], "science", "oquv"],
  ["Tursunoy Sodikova 1", [[860, 2]], "uzlit", "badiiy-l"],
  ["Tursunoy Sodikova 2", [[861, 2]], "uzlit", "badiiy-l"],
  ["Tursunoy Sodikova 3", [[862, 2]], "uzlit", "badiiy-l"],
  ["Tursunoy Sodikova 4", [[863, 2]], "uzlit", "badiiy-l"],
  ["Tursunoy Sodikova 5", [[864, 2]], "uzlit", "badiiy-l"],
  ["Tursunoy Sodikova 6", [[865, 2]], "uzlit", "badiiy-l"],
  ["Tushda kechgan umirlar", [[866, 2]], "uzlit", "badiiy-l"],
  ["Tushda kechgan umirlar. O'tkir Hoshimov", [[867, 3]], "uzlit", "badiiy-l"],
  ["Uch baqaloq", [[868, 1]], "uzlit", "badiiy-l"],
  ["Uch mushketyor", [[869, 2]], "uzlit", "badiiy-l"],
  ["Uch og’ayni botirlar", [[870, 1]], "uzlit", "badiiy-l"],
  ["Uch yuz oltmish to'rt kun (yangi nashr)", [[871, 1]], "uzlit", "badiiy-l"],
  ["Uchar gilam (qattik)", [[872, 2]], "uzlit", "badiiy-l"],
  ["Uliss sarguzashtlari", [[873, 1]], "uzlit", "badiiy-l"],
  ["Ulug'bek xazinasi", [[874, 2]], "uzlit", "badiiy-l"],
  ["Umar Sayfiddin \"Turk hikoyalari\"", [[875, 2]], "uzlit", "badiiy-l"],
  ["Umar Xayyom \"Navro'znoma\"", [[876, 2]], "uzlit", "badiiy-l"],
  ["Umar Xayyom \"Ruboiylar\"", [[877, 2]], "uzlit", "badiiy-l"],
  ["Umid Alp \"Qora shaxzoda\"", [[878, 1]], "uzlit", "badiiy-l"],
  ["Ur to'qmoq", [[879, 1]], "uzlit", "badiiy-l"],
  ["Urush va tinchlik. Lev Tolstoy", [[880, 1]], "world", "badiiy-l"],
  ["Urushning ayoldan yiroq qiyofasi", [[881, 2]], "uzlit", "badiiy-l"],
  ["Uzbekiston Respublikasining Konstitutsiyasi (uzbek/kiril)", [[882, 2]], "society", "siyosiy"],
  ["Uzbekiston Respublikasining Konstitutsiyasi (uzbek/lotin)", [[883, 2], [1246, 3]], "society", "siyosiy"],
  ["Vafo malikasi yoxud Amir Temur va Uljay oka kismati", [[884, 2]], "uzlit", "badiiy-l"],
  ["Valeybol musobaqa o'tkazish tartibi va qoidalari", [[885, 3]], "science", "oquv"],
  ["Vaqt bu pul", [[886, 1]], "science", "oquv"],
  ["Vasiliy Yan \"Botuxon\"", [[887, 2]], "uzlit", "badiiy-l"],
  ["Vasiliy Yan \"Chingizxon\"", [[888, 1]], "uzlit", "badiiy-l"],
  ["Vatan mexri", [[889, 1]], "science", "oquv"],
  ["Vijdon uyg'onur. Tohir Malik", [[890, 5]], "uzlit", "badiiy-l"],
  ["X. To'xtaboyev \"Jonginam, shartingni ayt\"", [[891, 2]], "uzlit", "badiiy-l"],
  ["X. To'xtaboyev \"Peshonasiga televizor yopishgan bolaning sarguzashtlari\"", [[892, 1]], "uzlit", "badiiy-l"],
  ["X.To'xtaboyev \"Qasoskorning oltin boshi\"", [[893, 2]], "uzlit", "badiiy-l"],
  ["Xajviy hikoyalar", [[894, 1]], "uzlit", "badiiy-l"],
  ["Xalima Xudoyberdieva Tanlangan asarlar", [[895, 2]], "uzlit", "badiiy-l"],
  ["Xalk og'zaki ijodi \"Ravshan\"", [[896, 2]], "uzlit", "badiiy-l"],
  ["Xalk og'zaki ijodi \"Rustam\"", [[897, 2]], "uzlit", "badiiy-l"],
  ["Xalk og'zaki ijodi 'Kuntug'mish\"", [[898, 2]], "uzlit", "badiiy-l"],
  ["Xalkimizning roziligi bizning faoliyatimizga berilgan eng", [[899, 3]], "society", "siyosiy"],
  ["Xalovat T.Malik", [[900, 2]], "uzlit", "badiiy-l"],
  ["Xalq bo'l elim M.Yusuf", [[901, 2]], "uzlit", "badiiy-l"],
  ["Xamid G’ulom", [[902, 2]], "uzlit", "badiiy-l"],
  ["Xamsa A.Navoiy", [[903, 2]], "uzlit", "badiiy-l"],
  ["Xaritaga tushmagan joy", [[904, 10]], "science", "oquv"],
  ["Xatar changalida", [[905, 1]], "uzlit", "badiiy-l"],
  ["Xazinalar oroli", [[906, 2]], "uzlit", "badiiy-l"],
  ["Xazrati Paxlovon ota xikoyatlari", [[907, 15]], "uzlit", "badiiy-l"],
  ["Xikmatlar shodasi", [[908, 1]], "uzlit", "badiiy-l"],
  ["Xiyonat ko'chasi", [[909, 2]], "uzlit", "badiiy-l"],
  ["Xoja Axror Valiy (3.Isxakova)", [[910, 2]], "science", "oquv"],
  ["Xojimurod", [[911, 3]], "uzlit", "badiiy-l"],
  ["Xorazmning so'ngi malikasi", [[912, 2]], "uzlit", "badiiy-l"],
  ["Xotiralar to'lqini G.Xojiev", [[913, 2]], "uzlit", "badiiy-l"],
  ["Xristomatiya 5-sinf 7-jilt", [[914, 1]], "school", "oquv"],
  ["Xristomatiya 5-sinf 8-jilt", [[915, 2]], "school", "oquv"],
  ["Xristomatiya 5-sinf 9-jilt", [[916, 2]], "school", "oquv"],
  ["Xristomatiya 6-sinf 6-jilt", [[917, 2]], "school", "oquv"],
  ["Xristomatiya 7-sinf 2-jilt", [[918, 1]], "school", "oquv"],
  ["Xristomatiya 7-sinf 3-jilt", [[919, 3]], "school", "oquv"],
  ["Xristomatiya 7-sinf 4-jilt", [[920, 3]], "school", "oquv"],
  ["Xristomatiya 7-sinf 5-jilt", [[921, 4]], "school", "oquv"],
  ["Xristomatiya 7-sinf 7-jilt", [[922, 2]], "school", "oquv"],
  ["Xristomatiya 7-sinf 8-jilt", [[923, 2]], "school", "oquv"],
  ["Xristomatiya 8-sinf 2-jilt", [[924, 2]], "school", "oquv"],
  ["Xristomatiya 8-sinf 4-jilt", [[925, 1]], "school", "oquv"],
  ["Xristomatiya 9-sinf 10-jilt", [[926, 2]], "school", "oquv"],
  ["Xristomatiya 9-sinf 11-jilt", [[927, 3]], "school", "oquv"],
  ["Xristomatiya 9-sinf 12-jilt", [[928, 2]], "school", "oquv"],
  ["Xristomatiya 9-sinf 13-jilt", [[929, 1]], "school", "oquv"],
  ["Xristomatiya 9-sinf 14-jilt", [[930, 4]], "school", "oquv"],
  ["Xristomatiya 9-sinf 2-jilt", [[931, 2]], "school", "oquv"],
  ["Xristomatiya 9-sinf 3-jilt", [[932, 3]], "school", "oquv"],
  ["Xristomatiya 9-sinf 4-jilt", [[933, 1]], "school", "oquv"],
  ["Xristomatiya 9-sinf 5-jilt", [[934, 3]], "school", "oquv"],
  ["Xristomatiya 9-sinf 6-jilt", [[935, 4]], "school", "oquv"],
  ["Xristomatiya 9-sinf 7-jilt", [[936, 3]], "school", "oquv"],
  ["Xristomatiya 9-sinf 8-jilt", [[937, 3]], "school", "oquv"],
  ["Xristomatiya 9-sinf 9-jilt", [[938, 1]], "school", "oquv"],
  ["Xumoyun va Akbar", [[939, 1]], "uzlit", "badiiy-l"],
  ["Xumoyun va Akbar P.Qodirov", [[940, 1]], "uzlit", "badiiy-l"],
  ["Xushqadam", [[941, 4]], "uzlit", "badiiy-l"],
  ["Y. Semyonov \"Bahorning o’n yetti lahzasi”", [[942, 1]], "uzlit", "badiiy-l"],
  ["Yarimta no'xat", [[943, 2]], "uzlit", "badiiy-l"],
  ["Yaxshidan buyuklik sari", [[944, 1]], "uzlit", "badiiy-l"],
  ["Yengil atletika", [[945, 3]], "science", "oquv"],
  ["Yettinchi qurbon", [[946, 2]], "uzlit", "badiiy-l"],
  ["Yigit shunday bo'lsa E.Malik", [[947, 2]], "uzlit", "badiiy-l"],
  ["Yolg’iz Xurshid Do'stmuhammad", [[948, 2]], "uzlit", "badiiy-l"],
  ["Yolg'onchi yor", [[949, 1]], "uzlit", "badiiy-l"],
  ["Yorqin kunlar nafasi", [[950, 2]], "uzlit", "badiiy-l"],
  ["Yosh Vyorterning iztiroblari", [[951, 3]], "uzlit", "badiiy-l"],
  ["Yoshlarda mafkuraviy immunitetni shakillantirish. M.Qurbonov, A.Qodirov, Sh. Akramova", [[952, 2]], "society", "siyosiy"],
  ["Yoshlarni harbiy vatanparvarlik ruhida tarbiyalashning dolzarb masalalari. Shaxnoza Akromova", [[953, 2]], "society", "siyosiy"],
  ["Yozuvchining baxti va baxtsizligi", [[954, 2]], "uzlit", "badiiy-l"],
  ["Yulduzlar mangu yonadi", [[955, 2]], "uzlit", "badiiy-l"],
  ["Yulduzli tunlar", [[956, 1]], "uzlit", "badiiy-l"],
  ["Yunon-Rim kurashi", [[957, 3]], "science", "oquv"],
  ["Yunus O'g'uz \"Amir Temur\"", [[958, 2]], "society", "siyosiy"],
  ["Z.M. Bobur \"Boburnoma\"", [[959, 2]], "uzlit", "badiiy-l"],
  ["Z.M. Bobur \"Har kimki vafo qilsa\"", [[960, 2]], "uzlit", "badiiy-l"],
  ["Zamondoshlar xotirasi Tursunboy Adashboev", [[961, 10]], "uzlit", "badiiy-l"],
  ["Zulm va muhabbat", [[962, 2]], "uzlit", "badiiy-l"],
  ["Zulmat diyorida", [[963, 2]], "uzlit", "badiiy-l"],
  ["Zulmat ichra nur", [[964, 5]], "uzlit", "badiiy-l"],
  ["Zumrad va qimmat", [[965, 2]], "uzlit", "badiiy-l"],
  ["Алишер Навоий \"Избранное \" (переиздание)", [[966, 2]], "uzlit", "badiiy-k"],
  ["Весёлки цифры", [[967, 8]], "science", "oquv"],
  ["Внекласный чтения", [[968, 1]], "kids", "oquv"],
  ["Вольная борьба", [[969, 3]], "arts", "badiiy-k"],
  ["Девочка из пустини", [[970, 5]], "world", "badiiy-k"],
  ["Зарубежный писатели", [[971, 1]], "world", "badiiy-k"],
  ["И.С.Тургенев \"Отцы и дети\" (переиздание)", [[972, 2]], "world", "badiiy-k"],
  ["Легенда и мифы народов мира \"Боги Олимпа\"", [[973, 1]], "world", "badiiy-k"],
  ["Легенды, мифы, факты Востока (внеклассное чтение по", [[974, 1]], "history", "badiiy-k"],
  ["Летучий корабль", [[975, 1]], "kids", "badiiy-k"],
  ["Литературная шкатулка \"Чтение в начальной школе\", №1", [[976, 1]], "kids", "badiiy-k"],
  ["Литературная шкатулка \"Чтение в начальной школе\", №2", [[977, 1]], "kids", "badiiy-k"],
  ["Литературная шкатулка \"Чтение в начальной школе\", №3", [[978, 1]], "kids", "badiiy-k"],
  ["М.Булгаков \"Избранное \"Собачье сердце\"(переиздание)", [[979, 2], [980, 1]], "world", "badiiy-k"],
  ["Марья краса долгая коса", [[981, 1]], "kids", "badiiy-k"],
  ["Новые приключения Мюнхаузена и Ходжа Насреддина", [[982, 2]], "world", "badiiy-k"],
  ["Остров сокровищ (переиздание)", [[983, 1]], "world", "badiiy-k"],
  ["Папугай золотом кувшине", [[984, 1]], "kids", "badiiy-k"],
  ["Попугай золотом кувшине", [[985, 1]], "kids", "badiiy-k"],
  ["Послание Президента Республики Узбекистан Мирзиёева Олий Мажлису (рус)", [[986, 4]], "society", "siyosiy"],
  ["Рассказы и басни для детей", [[987, 1]], "kids", "oquv"],
  ["Русские народные сказки 1", [[988, 1]], "kids", "badiiy-k"],
  ["Русские народные сказки 2", [[989, 1]], "kids", "badiiy-k"],
  ["Сказка для детей Летучий корабль", [[990, 1]], "kids", "badiiy-k"],
  ["Сказки дядушки Римуса", [[991, 1]], "kids", "badiiy-k"],
  ["Сказки и рассказки о животных (переиздание)", [[992, 2]], "kids", "badiiy-k"],
  ["Сказки о билом", [[993, 2]], "kids", "badiiy-k"],
  ["Сказки под подушки 1", [[994, 1]], "kids", "badiiy-k"],
  ["Сказки под подушки 2", [[995, 1]], "kids", "badiiy-k"],
  ["Сказки под подушки 3", [[996, 2]], "kids", "badiiy-k"],
  ["Сказки старого дубо, Сказки и рассказки о животных", [[997, 1]], "kids", "badiiy-k"],
  ["Узбекские народные сказки II. Я.Т.Джураев", [[998, 2]], "kids", "badiiy-k"],
  ["Химия для поступающих в вузов (yangi nashr)", [[999, 2]], "science", "oquv"],
  ["ХОББИТ, или туда и обратно", [[1000, 1]], "world", "badiiy-k"],
  ["Хрестоматия литературных произведения 1", [[1001, 3]], "school", "oquv"],
  ["Хрестоматия литературных произведения 2", [[1002, 3]], "school", "oquv"],
  ["Хрестоматия литературных произведения 3", [[1003, 3]], "school", "oquv"],
  ["Энциклопедия Юнного умника Автомобили", [[1004, 2]], "lang", "oquv"],
  ["Энциклопедия Юнного умника Динозавры", [[1005, 2]], "lang", "oquv"],
  ["A.Najmiddinov.Oltin olma.", [[1006, 1]], "english", "ingliz"],
  ["A.Navoiy. Farhod va Shirin. Xrestomatiya 34-jild", [[1007, 1]], "uzlit", "badiiy-l"],
  ["Adabiyotdan oliy o'quv yurtiga kiruvchilar uchun qo'llanma. Saparniyozova Muyassar", [[1008, 2]], "science", "oquv"],
  ["Akromova Feruzo. Oila ensiklopediyasi", [[1009, 1]], "science", "oquv"],
  ["Biz bilgan va bilmagan tarix. K.Nurjonov", [[1010, 1]], "english", "ingliz"],
  ["Cambridge IGCSE Physics Practical Workbook Gillian Nightingale", [[1011, 28]], "cambridge", "cambridge"],
  ["Cho'lpon. Kecha va kunduz. Xrestomatiya. 39-jild", [[1012, 1]], "uzlit", "badiiy-l"],
  ["Davlatyor Rahim.Olloqulixon.", [[1013, 1]], "uzlit", "badiiy-l"],
  ["Discovery education. Down to earth. Caroline shckleton. Level B1+", [[1014, 1]], "english", "ingliz"],
  ["Do'stlik gulshani.", [[1015, 1]], "uzlit", "badiiy-l"],
  ["E.Vohidov. Dilda ishq daryochadir", [[1016, 1]], "uzlit", "badiiy-l"],
  ["Erkin Samandar. Ogohiy daraxti.", [[1017, 1]], "uzlit", "badiiy-l"],
  ["G.Asqarova. Erkalik Imtiyozi.", [[1018, 1]], "uzlit", "badiiy-l"],
  ["Gulsara Ibodulla qizi. Muallim", [[1019, 1]], "uzlit", "badiiy-l"],
  ["ICT Starters Initial Steps. Victoria Ellis", [[1020, 1]], "english", "ingliz"],
  ["Isoqjon Nishonov. Xayot va ajal.", [[1021, 1]], "uzlit", "badiiy-l"],
  ["Jack C Richards' 50 Tips for Teacher Development", [[1022, 2]], "science", "oquv"],
  ["Masharif G'oyibov. Xiva tibbiyoti", [[1023, 3]], "science", "oquv"],
  ["Matmurod Davletov. Bog'dorchilik sirlari", [[1024, 1]], "uzlit", "badiiy-l"],
  ["Muhabbat To'raboyeva. Yig'layotgan g'ijjak", [[1025, 1]], "uzlit", "badiiy-l"],
  ["Munira Muhiddin.Oq kaplak.", [[1026, 2]], "uzlit", "badiiy-l"],
  ["N.A. Bonk. Ingliz tili o'quv qo'llanma 1-qism", [[1027, 1]], "lang", "oquv"],
  ["Nasiba Rizayeva. Ichimdagi men.", [[1028, 1]], "uzlit", "badiiy-l"],
  ["Odil Yoqubov xazinasidan. Ashurali Jo'rayev", [[1029, 1]], "uzlit", "badiiy-l"],
  ["O'ktam Davletov. Sevinchim dardim", [[1030, 1]], "uzlit", "badiiy-l"],
  ["O'tkir Hoshimov.Dunyoning Ishlari.", [[1031, 1]], "uzlit", "badiiy-l"],
  ["O'tkir Rahmat. Ohanglar rangi. II jild.Saylanma", [[1032, 1]], "uzlit", "badiiy-l"],
  ["P.Shermuhamedov. Yurtning teran tomirlari", [[1033, 1]], "uzlit", "badiiy-l"],
  ["Peter Lucantoni Introduction to English as a Second Language workbook Fourth edition", [[1034, 1]], "cambridge", "cambridge"],
  ["Pirimqul Qodirov. Yulduzli tunlar.", [[1035, 1]], "uzlit", "badiiy-l"],
  ["Qadimgi dunyo tarixi. F. Boynazarov", [[1036, 1]], "school", "mahalliy"],
  ["Robert Stivonson. Xazinalar oroli.", [[1037, 1]], "uzlit", "badiiy-l"],
  ["Shavkat Jumaniyozov. Xorazm shevasi kichik lug'ati.", [[1038, 3]], "lang", "oquv"],
  ["T.Malik. Alvido bolalik", [[1039, 1]], "uzlit", "badiiy-l"],
  ["Think Teacher's book 5. C1 Brian Hart.", [[1040, 5]], "science", "oquv"],
  ["UrDU. Ogahiyga armug'on.", [[1041, 1]], "science", "oquv"],
  ["X.Sh.Muxitdinova Test master", [[1042, 1]], "science", "oquv"],
  ["X.To'xtaboyev. Quyonlar saltanati", [[1043, 1]], "uzlit", "badiiy-l"],
  ["Yoshlar almanaxi. Jilg'alar qo'shig'i", [[1044, 1]], "uzlit", "badiiy-l"],
  ["Суфии. Лео Яковлевым.", [[1045, 1]], "world", "badiiy-k"],
  ["Zulfiya. Bahor keldi seni so'roqlab", [[1046, 1]], "uzlit", "badiiy-l"],
  ["Ishbilarmon kishilar", [[1047, 1]], "uzlit", "badiiy-l"],
  ["\"Qobusnoma\"", [[1049, 1]], "uzlit", "badiiy-l"],
  ["Muhammad Yusuf. Alyorim qolur", [[1050, 1]], "uzlit", "badiiy-l"],
  ["\"O'nta negr bolasi\"", [[1051, 1]], "uzlit", "badiiy-l"],
  ["Odam bo'lish qiyin", [[1052, 1]], "uzlit", "badiiy-l"],
  ["Alkimyogar. Paulo Koelo", [[1053, 1]], "world", "badiiy-l"],
  ["Everest va ummon", [[1054, 1]], "uzlit", "badiiy-l"],
  ["Shavkat Mirziyoyev HOZIRGI ZAMON va YANGI O'ZBEKISTON (lotin)", [[1055, 2]], "society", "siyosiy"],
  ["Shavkat Mirziyoyev HOZIRGI ZAMON va YANGI O'ZBEKISTON (kiril)", [[1056, 1]], "society", "siyosiy"],
  ["\"Tong yulduzi \" yoritgan olam (lotin)", [[1057, 1], [1058, 1]], "uzlit", "badiiy-l"],
  ["Imomning Maneken qizi. Omina Shenliko`g`li", [[1059, 3]], "uzlit", "badiiy-l"],
  ["Jimjitlik S.Ahmad", [[1060, 1]], "uzlit", "badiiy-l"],
  ["Odamiylik yo`li", [[1061, 1]], "uzlit", "badiiy-l"],
  ["\"Asrni qaritgan kun\" Ch.Aytmatov", [[1062, 1]], "world", "badiiy-l"],
  ["\"Eng sara asarlar\" Jim Ron", [[1063, 2]], "uzlit", "badiiy-l"],
  ["\"Yevgeniy Onegin\" A.S.Pushkin", [[1064, 1]], "world", "badiiy-l"],
  ["\"Borliq va Yo`qlik\" Ernest Xeminguey", [[1065, 1]], "world", "badiiy-l"],
  ["\"Diqqat\" Kel Nyuport", [[1066, 1]], "uzlit", "badiiy-l"],
  ["\"Bolalar uchun\" hikoyalar, ertaklar, masallar. Lev Tolstoy", [[1067, 1]], "kids", "badiiy-l"],
  ["Bu yerlarda hayot boshqacha. Q.Norqobil", [[1068, 1]], "uzlit", "badiiy-l"],
  ["10 dan ortiq qoida", [[1069, 1]], "science", "oquv"],
  ["Urush ayollar ishi emas", [[1070, 1]], "uzlit", "badiiy-l"],
  ["\"Eng sara asarlar\" Lev Tolstoy", [[1071, 1]], "world", "badiiy-l"],
  ["Tasodifiy ixtirolar. Qo`shimcha dars", [[1072, 1]], "science", "oquv"],
  ["A. Konan Doyl \"Sherlok\" To`rtovlon belgisi", [[1073, 1]], "world", "badiiy-l"],
  ["Ikki qalb izdoshlari", [[1074, 29]], "uzlit", "badiiy-l"],
  ["Shermuhammadbek qo'rboshi. M.Xo`jayev", [[1075, 1]], "uzlit", "badiiy-l"],
  ["Bo`ri o`g`li hikoyalari. Jek London", [[1076, 1]], "world", "badiiy-l"],
  ["Jaholatga qarshi ma`rifat (o`quv qo`llanma)", [[1077, 1]], "science", "oquv"],
  ["Mening noma'lum sohibjamolim", [[1078, 1]], "uzlit", "badiiy-l"],
  ["Gyoto yurist. Akmal Saidov", [[1079, 2]], "uzlit", "badiiy-l"],
  ["Izquvar Puaro. Agata Kristi", [[1080, 1]], "world", "badiiy-l"],
  ["Duo olgan kelinchak. Erkin Malik", [[1081, 1]], "uzlit", "badiiy-l"],
  ["Hayvonlarning ajoyib olami", [[1082, 1]], "science", "oquv"],
  ["O`zbek tilining izohli lug`ati", [[1083, 6]], "lang", "oquv"],
  ["Axborot texnologiyalari atamalarining izohli lug`ati", [[1084, 1]], "lang", "oquv"],
  ["Английский язык для детей", [[1085, 1]], "lang", "oquv"],
  ["Uyimni sog`indim….. Elchin Safarli", [[1086, 1]], "uzlit", "badiiy-l"],
  ["Katta umidlar. Charli Dikkens", [[1087, 1]], "world", "badiiy-l"],
  ["So`nggi saboq. Alfons Dode", [[1088, 1]], "uzlit", "badiiy-l"],
  ["Konfutsiy. K.M.Karyagin", [[1089, 1]], "uzlit", "badiiy-l"],
  ["Al-Khorezmi, Al-Beruni and Beruni's \"Theory of shadows\"", [[1090, 10]], "english", "ingliz"],
  ["2021-yil. O'zb. Res. Prezidenti Sh.Mirziyoyevning oliy majlisga Murojaatnomasi", [[1091, 3]], "society", "siyosiy"],
  ["2023-yil. O'zb. Res. Prezidenti Sh.Mirziyoyevning oliy majlisga Murojaatnomasi", [[1092, 3]], "society", "siyosiy"],
  ["\"Yuksak ma'naviyat yengilmas kuch\" kitobini o`rganish bo`yicha o'quv qo`llanma", [[1093, 1]], "society", "siyosiy"],
  ["Metodika o`qitish bo`yicha qo`llanma", [[1094, 1]], "science", "oquv"],
  ["2021…", [[1095, 1]], "science", "oquv"],
  ["Omonat uzuk. Ibratli ertaklar", [[1096, 3]], "kids", "badiiy-l"],
  ["Abu Mansur Moturidiy", [[1097, 1]], "uzlit", "badiiy-l"],
  ["Mehrigiyoh (mashhur qo`shiqlar kutubxonasi", [[1098, 1]], "science", "oquv"],
  ["Mening ertaklar kolleksiyam. Kurd xalq ertaklari", [[1099, 1]], "kids", "badiiy-l"],
  ["Garri Potter va maxfiy xona", [[1100, 1]], "uzlit", "badiiy-l"],
  ["Tinchlikni ulug`laymiz. Safar Barnoyev", [[1101, 1]], "uzlit", "badiiy-l"],
  ["Dunyo daholari. Leanardo da Vinchi", [[1102, 1]], "uzlit", "badiiy-l"],
  ["Moziy daftaridan Sahifalar. R.Boytullayev", [[1103, 1]], "uzlit", "badiiy-l"],
  ["Gulhaniy Zambulmasal", [[1104, 1]], "uzlit", "badiiy-l"],
  ["Beparvolikning nozik san'anti. Mark Menson", [[1105, 2]], "science", "oquv"],
  ["Ufq. Said Ahmad", [[1106, 1]], "uzlit", "badiiy-l"],
  ["Muqaddimat Ul-adab. Mahmud Zamaxshariy", [[1107, 1]], "uzlit", "badiiy-l"],
  ["Halima Xudayberdiyevna", [[1108, 2]], "uzlit", "badiiy-l"],
  ["O'zbek tili sinonimlarining katta izohli lug`ati", [[1109, 2]], "lang", "oquv"],
  ["Islom ensiklopediyasi", [[1110, 1]], "science", "oquv"],
  ["Inson qadri uchun, el-yurt farovonligini uchun. SH.Mirziyoyev", [[1111, 4]], "society", "siyosiy"],
  ["Hayrat lahzalari", [[1112, 14]], "uzlit", "badiiy-l"],
  ["Mehrim mevasi", [[1113, 1]], "uzlit", "badiiy-l"],
  ["Aytmay deyman-u … bo`lgan voqealarda", [[1114, 1]], "uzlit", "badiiy-l"],
  ["Hayot saboqlari. Nodir Otajonov", [[1115, 1]], "uzlit", "badiiy-l"],
  ["Hayot yo`llarida .Qo`zi Davlat", [[1116, 1]], "uzlit", "badiiy-l"],
  ["O'zlik.Azim Suyun", [[1117, 1]], "uzlit", "badiiy-l"],
  ["Poirot. Black koffee. Cigalha Christie", [[1118, 1]], "english", "ingliz"],
  ["Poirot. Appointment with death. Cigalha Christie", [[1119, 1]], "english", "ingliz"],
  ["Poirot. The ABC Murders. Cigalha Christie", [[1120, 1]], "english", "ingliz"],
  ["Poirot. Thee ACT Tragedy. Cigalha Christie", [[1121, 1]], "english", "ingliz"],
  ["Poirot. The murder of roger ackroyd. Cigalha Christie", [[1122, 1]], "english", "badiiy-l"],
  ["Poirot. Cards on the table. Cigalha Christie", [[1123, 1]], "english", "badiiy-l"],
  ["Poirot. The mystery of the blue train. Cigalha Christie", [[1124, 1]], "english", "badiiy-l"],
  ["Poirot. Hercule poirot's christmas. Cigalha Christie", [[1125, 1]], "uzlit", "badiiy-l"],
  ["Poirot. The big four. Cigalha Christie", [[1126, 1]], "english", "badiiy-l"],
  ["The Brothers Hawthorne", [[1127, 1]], "english", "badiiy-l"],
  ["The Grandest game", [[1128, 1]], "english", "badiiy-l"],
  ["Franz Kafka. The Trial", [[1129, 1]], "english", "badiiy-l"],
  ["The secret history Donna tartt", [[1130, 1]], "english", "badiiy-l"],
  ["Richard osman. The Thursday murder club", [[1131, 1]], "english", "badiiy-l"],
  ["Theseus and the Minotaur", [[1132, 1]], "english", "badiiy-l"],
  ["Tales from Hans Andersen", [[1133, 1]], "english", "badiiy-l"],
  ["Thinking, Fast and Slow. Daniel Kahneman", [[1134, 1]], "english", "badiiy-l"],
  ["The Body Keeps The Score", [[1135, 1]], "english", "badiiy-l"],
  ["Stories of Survival. Fiona Beddall. Level 3", [[1136, 1]], "english", "badiiy-l"],
  ["Five Famous Fairy Tales, Level 2", [[1137, 1]], "english", "badiiy-l"],
  ["Collins EAP. Lectures Learn listening and note-taking skills", [[1138, 1]], "english", "badiiy-l"],
  ["Oxford. The Monkey's Paw", [[1139, 1]], "english", "badiiy-l"],
  ["Oxford. White Death", [[1140, 1]], "uzlit", "badiiy-l"],
  ["Oxford. A Tale of Two Cities", [[1141, 1]], "english", "badiiy-l"],
  ["Oxford. Treasure island", [[1142, 2]], "uzlit", "badiiy-l"],
  ["Oxford. Chemical Secret", [[1143, 1]], "uzlit", "badiiy-l"],
  ["Oxford. Huckleberry Finn", [[1144, 1]], "uzlit", "badiiy-l"],
  ["Oxford. Skyjack", [[1145, 1]], "uzlit", "badiiy-l"],
  ["Oxford. The Accidental Tourist", [[1146, 1]], "english", "badiiy-l"],
  ["Oxford. The Canterville Ghost", [[1147, 1]], "english", "badiiy-l"],
  ["Oxford. This Rough Magic", [[1148, 2]], "uzlit", "badiiy-l"],
  ["Oxford. The Hound of the Baskervilles", [[1149, 1]], "english", "badiiy-l"],
  ["Oxford. The Phantom of the opera", [[1150, 1]], "english", "badiiy-l"],
  ["Oxford. The President's Murderer", [[1151, 1]], "english", "badiiy-l"],
  ["Oxford. The wind in the willows", [[1152, 1]], "english", "badiiy-l"],
  ["Oxford. Frankenstein", [[1153, 1]], "uzlit", "badiiy-l"],
  ["Oxford. Through the looking-Glass", [[1154, 1]], "english", "badiiy-l"],
  ["Cambridge. Excellenge in Bilingual Education A Guide for school principals", [[1155, 1]], "cambridge", "cambridge"],
  ["Cambridge. Designing and implementing a professional development programme", [[1156, 1]], "cambridge", "cambridge"],
  ["Cambridge. Language awareness in teaching a toolkit for content and language teachers", [[1157, 1]], "cambridge", "cambridge"],
  ["Cambridge. Teaching statistics", [[1158, 1]], "cambridge", "cambridge"],
  ["Cambridge. Teaching probability", [[1159, 1]], "cambridge", "cambridge"],
  ["Cambridge. ART & design", [[1160, 2]], "cambridge", "cambridge"],
  ["Cambridge. Modern foreign languages", [[1161, 1]], "cambridge", "cambridge"],
  ["O`lguncha sizni derman. Oshiq Erkin", [[1162, 1]], "uzlit", "badiiy-l"],
  ["Yaxshidir achchiq haqiqat. G.Umarova", [[1163, 2]], "uzlit", "badiiy-l"],
  ["Uch sayyohning safari. X.To`xtabayev", [[1164, 1]], "uzlit", "badiiy-l"],
  ["Moviy barqut siri. G.Jamilova", [[1165, 1]], "uzlit", "badiiy-l"],
  ["G'aroyib skripka. Keyt Shopen", [[1166, 1]], "uzlit", "badiiy-l"],
  ["Mangu latofat. I.G`afurov", [[1167, 1]], "uzlit", "badiiy-l"],
  ["И дольше века длится день…..Чингиз Айтматов", [[1168, 1]], "world", "badiiy-k"],
  ["Вильям Шекспир исторические драмы", [[1169, 1]], "world", "badiiy-k"],
  ["Евгений Онегин. А.С.Пушкин", [[1170, 1]], "world", "badiiy-k"],
  ["Sehrgarning uzugi. I.Nishonov", [[1171, 2]], "uzlit", "badiiy-l"],
  ["Xorazm qo`ng`irot inoqlari shajarasi", [[1172, 1]], "science", "oquv"],
  ["Qalb sadoqati. E.Vohidov", [[1173, 1]], "uzlit", "badiiy-l"],
  ["Tajribalar. A.Abdulla", [[1174, 1]], "uzlit", "badiiy-l"],
  ["Dunyo daholari. Albert Eynshteyn Serqirra daho", [[1175, 1]], "uzlit", "badiiy-l"],
  ["Sog`inch sohili. G'ulom Shomurod", [[1176, 1]], "uzlit", "badiiy-l"],
  ["Odil Hokim (bolalar uchun)", [[1177, 4]], "kids", "badiiy-l"],
  ["Sharq hikoyati va rivoyatlari", [[1178, 1]], "uzlit", "badiiy-l"],
  ["Ahloqul-muhsiniyn. Husain voiz koshifiy", [[1179, 1]], "uzlit", "badiiy-l"],
  ["Bolalikning qo`lidan tutib", [[1180, 2]], "uzlit", "badiiy-l"],
  ["O`zbek tili frazeologik lug`ati", [[1181, 1]], "lang", "oquv"],
  ["Dao. Fazilatlar kitobi. Lao-zi", [[1182, 5]], "uzlit", "badiiy-l"],
  ["Oq qovunning bolasi. A.Abdurahmov", [[1183, 2]], "uzlit", "badiiy-l"],
  ["uchar hammom. M.Yo`ldosheva", [[1184, 2]], "uzlit", "badiiy-l"],
  ["Diydor. M.Hazratqulov", [[1185, 3]], "uzlit", "badiiy-l"],
  ["Vavilonlik eng boy odam. Jorj Samyuel Kleyson", [[1186, 2]], "uzlit", "badiiy-l"],
  ["Dunyo daholari. Kompyuterga jon bergan odam", [[1187, 1]], "uzlit", "badiiy-l"],
  ["Tomayotgan ko`ngil. O'ktamoy", [[1188, 1]], "uzlit", "badiiy-l"],
  ["Och bo`ri. O`zbek xalq ertaklari", [[1189, 3]], "kids", "badiiy-l"],
  ["Dunyo daholari. Muhammad Ali Barcha davlatlarning eng buyuk bokschisi", [[1190, 2]], "uzlit", "badiiy-l"],
  ["Badiiylik bezavol yangilik. A.Rasulov", [[1191, 2]], "uzlit", "badiiy-l"],
  ["Armug'on. Qadam G'oyib", [[1192, 1]], "uzlit", "badiiy-l"],
  ["Najot mabudi. Jumanazar Yusupov", [[1193, 1]], "uzlit", "badiiy-l"],
  ["Qiziqarli matematika Y.I.Perelman", [[1194, 1]], "science", "oquv"],
  ["Oqshom fojeasi. I.Nishonov", [[1195, 1]], "uzlit", "badiiy-l"],
  ["Rohibning qayg`usi", [[1196, 1]], "uzlit", "badiiy-l"],
  ["Siyosatnoma (siyar ul-muluk)", [[1197, 1]], "society", "siyosiy"],
  ["Bir so`z….", [[1198, 1]], "uzlit", "badiiy-l"],
  ["Ayozi cho`kayotgan bahor. Akbar Mirzo", [[1199, 1]], "uzlit", "badiiy-l"],
  ["So'z sandiqchasi. N.Mahmudov", [[1200, 1]], "uzlit", "badiiy-l"],
  ["O`zbek tilining katta imlo lug`ati", [[1201, 1]], "lang", "oquv"],
  ["Yaldo kechasi", [[1202, 1]], "uzlit", "badiiy-l"],
  ["Oqdarband xotira kitobi. Yu.Rahmonova, X.Matnazar", [[1203, 1]], "uzlit", "badiiy-l"],
  ["Kahf-Qadimgi Toshkent va toshkentliklar. A.Muhammadjonov", [[1204, 1]], "science", "oquv"],
  ["Bir kunlik qo`nalg`a. Jek london", [[1205, 1]], "world", "badiiy-l"],
  ["O`zbek oilasi. O.Bo`riyev, M.Usmonov", [[1206, 1]], "uzlit", "badiiy-l"],
  ["Osmon qaydan boshlanar. T.Adashboyev", [[1207, 1]], "uzlit", "badiiy-l"],
  ["Chorlov. Abdulhamid Parda", [[1208, 1]], "uzlit", "badiiy-l"],
  ["Buyuk shoir va mutafakkir. Natan Mallayev", [[1209, 1]], "uzlit", "badiiy-l"],
  ["Oq ro`mol. Matluba Yusuf", [[1210, 1]], "uzlit", "badiiy-l"],
  ["Oq kapalak. Munira Muhiddin", [[1211, 2]], "uzlit", "badiiy-l"],
  ["Hamal Ayvoni. Eshqobil Shukur", [[1212, 1]], "uzlit", "badiiy-l"],
  ["Biz bilgan va bilmagan tarix. Komil Nurjonov", [[1213, 1]], "history", "oquv"],
  ["Die neuen Abenteur Hodscha Nasreddin", [[1214, 2]], "uzlit", "badiiy-l"],
  ["Birinchi renesans allomalari", [[1215, 1]], "science", "oquv"],
  ["Ikkinchi Renessans allomalari", [[1216, 1]], "science", "oquv"],
  ["Donishmandlar tuhfasi.Ruboiylar", [[1217, 1]], "uzlit", "badiiy-l"],
  ["Kechikkan fasl. Saylanma. Avaz O`tar", [[1218, 1]], "uzlit", "badiiy-l"],
  ["Seni sevaman hayot. G.Jo`rayeva", [[1219, 2]], "uzlit", "badiiy-l"],
  ["Ivan Krilov. Oqqush, cho`rtanbaliq va qisqichbaqa", [[1220, 1]], "uzlit", "badiiy-l"],
  ["Oila yoki oila boshqarish tartiblari. Abdurauf Fitrat", [[1221, 1]], "science", "oquv"],
  ["Falsafa qisqacha izohli lug`at", [[1222, 1]], "lang", "oquv"],
  ["O'zbek xalq paremalarining sinonimik lug`ati", [[1223, 1]], "lang", "oquv"],
  ["Mening ertaklar kolleksiyam. Dog`iston xalq ertaklari", [[1224, 1]], "kids", "badiiy-l"],
  ["Saylanma. Tursun Ali", [[1225, 1]], "uzlit", "badiiy-l"],
  ["Judolik diyori, Murod Mansur", [[1226, 1]], "uzlit", "badiiy-l"],
  ["Saylanma. Qamchibek Kenja", [[1227, 1]], "uzlit", "badiiy-l"],
  ["Muvaffaqiyatli insonlarning 7 ko`nikmasi. Stiven R.Kovi", [[1228, 1]], "science", "oquv"],
  ["Nur borki, soya bor. O'.Xoshimov", [[1229, 1]], "uzlit", "badiiy-l"],
  ["Hayot va ajal. Isoqjon Nishonov", [[1230, 1]], "uzlit", "badiiy-l"],
  ["Tolzordan esgan shamol. Kennet Grexem", [[1231, 1]], "uzlit", "badiiy-l"],
  ["Hikmatlar va hikoyalar. Abulfaraj", [[1232, 1]], "science", "oquv"],
  ["Muhabbat fasli. Mullanafas", [[1233, 1]], "uzlit", "badiiy-l"],
  ["Ko`ksimdagi yulduzlar. G`ayrat Majid", [[1234, 1]], "uzlit", "badiiy-l"],
  ["Surat va chizgilar. Shuxrat Rizayev", [[1235, 1]], "uzlit", "badiiy-l"],
  ["Novvoylik terminlari izohli lug`ati. M.Abdiyev, A.Ibatova", [[1236, 1]], "lang", "oquv"],
  ["Чего только случилось (рассказы и басни для детей)", [[1237, 1]], "world", "badiiy-k"],
  ["Sohibchangal. Gustav Emar", [[1238, 1]], "uzlit", "badiiy-l"],
  ["Majnunsoat. Go`zal Begim", [[1239, 4]], "uzlit", "badiiy-l"],
  ["Ozod Sharofiddinov saboqlari. Shukur Qurbon", [[1240, 1]], "uzlit", "badiiy-l"],
  ["Asil Rashidov safdoshlari nigohida", [[1241, 2]], "uzlit", "badiiy-l"],
  ["Qanday qilib do`st orttirish va odamlarga ta'sir etish mumkin? Deyl Karnegi", [[1242, 2]], "science", "oquv"],
  ["Tarki dunyo. Jonrid Abdullaxonov", [[1243, 1]], "uzlit", "badiiy-l"],
  ["O`zbek tilining o'quv imlo lug`ati", [[1244, 1]], "lang", "oquv"],
  ["O`zbek xalq so`zlari", [[1245, 1]], "science", "oquv"],
  ["Uzbekiston Respublikasining Konstitutsiyasi (uzbek/kril)", [[1247, 6], [1248, 3]], "society", "siyosiy"],
  ["Uzbekiston Respublikasining Konstitutsiyasi (rus tili)", [[1249, 6]], "society", "siyosiy"],
  ["Шавкат Мирзиёев. Во имя чести и достониства человека, во имя благополучия народа", [[1250, 1]], "society", "siyosiy"],
  ["Shavkat Mirziyoyev. Xalqchil islohotlar xalqimiz manfaatlariga xizmat qiladi", [[1251, 1]], "society", "siyosiy"],
  ["Think Level 5 TB", [[1252, 5]], "cambridge", "cambridge"],
  ["Matematika daftari (1-qism) 7-sinf", [[1253, 24]], "school", "mahalliy"],
  ["Fizika 7 sinf", [[1254, 24]], "school", "mahalliy"],
  ["Biologiya (mashq daftari 7-sinf", [[1255, 24]], "school", "mahalliy"],
  ["Ingliz tili (mashq daftari) 11-sinf", [[1256, 24]], "school", "mahalliy"],
  ["Tarbiya 9-sinf", [[1257, 24]], "school", "mahalliy"],
  ["Ingliz tili 7-sinf", [[1258, 24]], "school", "mahalliy"],
  ["Ingliz tili (mashq daftari) 7-sinf", [[1259, 24]], "school", "mahalliy"],
  ["Ingliz tili (mashq daftari) 8-sinf", [[1260, 24]], "school", "mahalliy"],
  ["Tarbiya 10-sinf", [[1261, 24]], "school", "mahalliy"],
  ["Fizika 11-sinf", [[1262, 24]], "school", "mahalliy"],
  ["Biologiya 11-sinf", [[1263, 24]], "school", "mahalliy"],
  ["Fizika mashq daftari 7-sinf", [[1264, 24]], "school", "mahalliy"],
  ["Kimyo 7-sinf", [[1265, 24]], "school", "mahalliy"],
  ["Kimyo mashq daftari 7-sinf", [[1266, 24]], "school", "mahalliy"],
  ["Biologiya 7-sinf", [[1267, 24]], "school", "mahalliy"],
  ["Ingliz tili (mashq daftari) 9-sinf", [[1268, 24]], "school", "mahalliy"],
  ["Tadbirkorlik asoslari 11-sinf", [[1269, 24]], "school", "mahalliy"],
  ["Ingliz tili 8-sinf", [[1270, 24]], "school", "mahalliy"],
  ["Ingliz tili 9-sinf", [[1271, 24]], "school", "mahalliy"],
  ["Ona tili 7-sinf", [[1272, 24]], "school", "mahalliy"],
  ["Ingliz tili (mashq daftari) 10-sinf", [[1273, 24]], "school", "mahalliy"],
  ["Astranomiya 11-sinf", [[1274, 24]], "school", "mahalliy"],
  ["Matematika (1-qism) 11-sinf", [[1275, 24]], "school", "mahalliy"],
  ["Kimyo 11-sinf", [[1276, 24]], "school", "mahalliy"],
  ["Tarbiya 11-sinf", [[1277, 24]], "school", "mahalliy"],
  ["Algebra 8-sinf", [[1278, 24]], "school", "mahalliy"],
  ["tarbiya 8-sinf", [[1279, 24]], "school", "mahalliy"]
];
/*</catalog>*/
/*<seedcode>*/
const SEED = 1;   // raise it when CATALOG grows: a library saved before that gets the new titles and copies added
/** Adds every title and copy of CATALOG that the library does not have yet. Nothing is changed or taken away, so running it again is harmless. */
function mergeCatalog(d) {
  if ((d.seed || 0) >= SEED) return d;
  const titleKey = (s) => String(s || '').toLowerCase().replace(/[\s'’‘`ʻʼ]/g, '');
  const numberKey = (s) => String(s || '').toLowerCase().replace(/[\s'’‘`ʻʼ\-_.\/№#]/g, '').replace(/к/g, 'k');
  const books = d.books.slice(), copies = d.copies.slice(), byTitle = new Map(), taken = new Set(copies.map((c) => numberKey(c.barcode)));
  books.forEach((b) => [b.enTitle, b.uzTitle].forEach((x) => { const k = titleKey(x); if (k && !byTitle.has(k)) byTitle.set(k, b); }));
  let bookId = books.reduce((n, b) => Math.max(n, b.id), 0), copyId = copies.reduce((n, c) => Math.max(n, c.id), 0);
  CATALOG.forEach(([title, rows, cat, lab]) => {
    let b = byTitle.get(titleKey(title));
    if (!b) { b = { id: ++bookId, isbn: null, enTitle: title, enAuthor: '', uzTitle: title, uzAuthor: '', ...(cat ? { cat } : {}), ...(lab ? { nashr: lab } : {}) }; books.push(b); byTitle.set(titleKey(title), b); }
    rows.forEach(([row, n]) => {
      for (let i = 1; i <= n; i++) {
        const barcode = `K${row}-${String(i).padStart(2, '0')}`, k = numberKey(barcode);
        if (!taken.has(k)) { taken.add(k); copies.push({ id: ++copyId, bookId: b.id, barcode, status: 'AVAILABLE', condition: 'GOOD', shelf: '', fund: 'U' }); }
      }
    });
  });
  return { ...d, books, copies, seed: SEED };
}
// ---- The two funds of the library and the kind of each book, as the school's own lists have them.
// U: the general fund (Umumiy kitoblar, inventory of 31.05.2026), copies K<row>-<n>. B: the donated fund (beg‘araz berilgan
// kitoblar, report of 30.11.2026), copies B<line>-<n>. Every copy says which fund it belongs to; every book says its kind
// ("Nashrlar nomi"), and a copy whose line in the list has another kind than its book keeps its own.
const FUND_SEED = 1;   // raise it when the school sends new lists: missing books and copies are added, nothing is taken away
const UM_NEW_FROM = 1570;   // general-fund rows before this one came with the first list; a copy of theirs that is gone was taken out at the desk
function seedFunds(d) {
  if ((d.fundSeed || 0) >= FUND_SEED || !CATALOG.length) return d;
  const titleKey = (s) => String(s || '').toLowerCase().replace(/[\s'’‘`ʻʼ]/g, '');
  const numberKey = (s) => String(s || '').toLowerCase().replace(/[\s'’‘`ʻʼ\-_.\/№#]/g, '').replace(/к/g, 'k');
  const books = d.books.map((b) => ({ ...b })), copies = d.copies.map((c) => ({ ...c }));
  const byTitle = new Map(), byNumber = new Map(copies.map((c) => [numberKey(c.barcode), c])), ofBook = new Map();
  books.forEach((b) => [b.enTitle, b.uzTitle].forEach((x) => { const k = titleKey(x); if (k && !byTitle.has(k)) byTitle.set(k, b); }));
  copies.forEach((c) => { if (!ofBook.has(c.bookId)) ofBook.set(c.bookId, []); ofBook.get(c.bookId).push(c); });
  let bookId = books.reduce((n, b) => Math.max(n, b.id), 0), copyId = copies.reduce((n, c) => Math.max(n, c.id), 0);
  const listed = /^[KB]\d+-\d+$/i;
  const bookOf = (title, cat, lab) => {
    let b = byTitle.get(titleKey(title));
    if (!b) { b = { id: ++bookId, isbn: null, enTitle: title, enAuthor: '', uzTitle: title, uzAuthor: '', ...(cat ? { cat } : {}) }; books.push(b); byTitle.set(titleKey(title), b); }
    if (!b.cat && cat) b.cat = cat;
    if (!b.nashr && lab) b.nashr = lab;
    return b;
  };
  const mark = (c, fund, lab, b) => { if (!c.fund) c.fund = fund; if (lab && lab !== b.nashr && !c.nashr) c.nashr = lab; };
  const add = (b, barcode, fund, lab) => {
    const c = { id: ++copyId, bookId: b.id, barcode, status: 'AVAILABLE', condition: 'GOOD', shelf: '', fund, ...(lab && lab !== b.nashr ? { nashr: lab } : {}) };
    copies.push(c); byNumber.set(numberKey(barcode), c);
    if (!ofBook.has(b.id)) ofBook.set(b.id, []); ofBook.get(b.id).push(c);
  };
  CATALOG.forEach(([title, rows, cat, lab]) => {
    const b = bookOf(title, cat, lab);
    rows.forEach(([row, n, own]) => {
      for (let i = 1; i <= n; i++) {
        const barcode = `K${row}-${String(i).padStart(2, '0')}`, c = byNumber.get(numberKey(barcode));
        if (c) mark(c, 'U', own || lab, b); else if (row >= UM_NEW_FROM) add(b, barcode, 'U', own || lab);
      }
    });
  });
  BEGARAZ.forEach(([title, rows, cat, lab]) => {
    const b = bookOf(title, cat, lab);
    // copies the librarian typed in by hand before this list came are the same books: they join the fund instead of being doubled
    const mine = (ofBook.get(b.id) || []).filter((c) => !listed.test(String(c.barcode)));
    const joined = mine.filter((c) => c.fund === 'B'), loose = mine.filter((c) => !c.fund);   // joined: taken in on an earlier run
    rows.forEach(([row, n, own]) => {
      for (let i = 1; i <= n; i++) {
        const barcode = `B${row}-${String(i).padStart(2, '0')}`, c = byNumber.get(numberKey(barcode));
        if (c) mark(c, 'B', own || lab, b); else if (joined.length) joined.shift(); else if (loose.length) mark(loose.shift(), 'B', own || lab, b); else add(b, barcode, 'B', own || lab);
      }
    });
  });
  return { ...d, books, copies, fundSeed: FUND_SEED };
}
const CAT_SEED = 1;   // raise it when the categories in CATALOG are revised: titles without a category then get theirs
/** Gives every title of the school's list its category, once. A category the librarian set or changed stays. */
function seedCats(d) {
  if ((d.catSeed || 0) >= CAT_SEED || !CATALOG.length) return d;
  const key = (s) => String(s || '').toLowerCase().replace(/[\s'’‘`ʻʼ]/g, ''), of = new Map();
  CATALOG.forEach(([title, , cat]) => { if (cat && !of.has(key(title))) of.set(key(title), cat); });
  const books = d.books.map((b) => (b.cat ? b : (() => { const c = of.get(key(b.enTitle)) || of.get(key(b.uzTitle)); return c ? { ...b, cat: c } : b; })()));
  return { ...d, books, catSeed: CAT_SEED };
}
const HOUSE_SEED = 1;   // raise it when the school sends a new list of houses: every listed student is then put into their house again
/** Puts the students on the school's house lists (ROSTER.houses) into their houses, once. What the librarian changes afterwards stays. */
function seedHouses(d) {
  if ((d.houseSeed || 0) >= HOUSE_SEED || !ROSTER.houses || !ROSTER.houses.length) return d;
  const of = new Map();
  ROSTER.houses.forEach(([house, names]) => names.forEach((name) => of.set(name, house)));
  const people = d.people.map((p) => (p.kind === 'student' && of.has(p.enName) && p.house !== of.get(p.enName) ? { ...p, house: of.get(p.enName) } : p));
  return { ...d, people, houseSeed: HOUSE_SEED };
}
/*</seedcode>*/
// The personal codes that were handed out on paper: reader number -> [code, name]. build-netlify.py copies them here from
// pins.json (kept outside the page, like this file). They are given to the listed people once: a library that has not
// had them yet (data.pinSeed) gets them on its next read, so the paper slips work from the first minute. After that
// the desk is in charge: a new code from the librarian stays.
/*<pins>*/
const PIN_SEED = 1;
const PINS = {"S-001":["875597","Allaberganova Xusniya"],"S-002":["982332","Amonboyev Fazliddin"],"S-003":["784087","Azimov Ulug‘bek"],"S-004":["361982","Bekpo‘latov A’zamjon"],"S-005":["472607","Durdibayev Temur"],"S-006":["395163","Egamberdiyev Shohjahon"],"S-007":["810882","Jumanazarov Shohjahon"],"S-008":["964567","Karimbayev Asrorbek"],"S-009":["103530","Kutlimuratov Muhammadmurod"],"S-010":["573145","Mametov Bobur"],"S-011":["597349","Matchonova Laziza"],"S-012":["804328","Matkarimov Azizbek"],"S-013":["332492","Maxsudov Shixnazar"],"S-014":["365658","Muxiddinov Bahodirjon"],"S-015":["713228","Otaboyev Aslbek"],"S-016":["362374","Palvannazirov Javohirbek"],"S-017":["141177","Po‘latova Aziza"],"S-018":["941671","Rahmanov Nurmuhammad"],"S-019":["107799","Saparbayeva Umida"],"S-020":["323134","Shamuratov Sadulla"],"S-021":["106576","Soburov Sarvarbek"],"S-022":["401778","Sultonbayev Mehrojbek"],"S-023":["256992","Sultonov Abror"],"S-024":["342839","Xolmurodov Suroj"],"S-025":["218182","Abdullayev Bunyodbek"],"S-026":["999874","Axmedov Rajabboy"],"S-027":["439725","Axmedov Sardorbek"],"S-028":["862110","Baxramov Musobek"],"S-029":["219325","Begnazarov Abdulaziz"],"S-030":["839380","Egamberganov Artur"],"S-031":["566157","Ermatov Kamronbek"],"S-032":["713046","Farxodov Abrorbek"],"S-033":["627514","Ismailov Iskandar"],"S-034":["133926","Janibekov Islombek"],"S-035":["267486","Kamilbayeva Dilnura"],"S-036":["964679","Kurbanbayev Asilbek"],"S-037":["752289","Kurbobayev Masharip"],"S-038":["492129","Nuroddinova Yulduz"],"S-039":["365700","Nurullayev Muhammadali"],"S-040":["416724","Ollaberganov Abduakbar"],"S-041":["107616","Ollaberganova Shahnoza"],"S-042":["420917","Otaxonova Munira"],"S-043":["758190","Rajabboyev Hojiakbar"],"S-044":["496572","Raxmatullayeva Shohina"],"S-045":["463924","Saidnazarova Dilfuza"],"S-046":["727611","Suvanova Hamida"],"S-047":["281166","Tuxtabayev Davud"],"S-048":["481657","Umarjonov Dovud"],"S-049":["730041","Abdullayev Azizbek"],"S-050":["511846","Ataxonov Akbarjon"],"S-051":["407303","Atayeva Barno"],"S-052":["271592","Azimov Boburbek"],"S-053":["117730","Baxtiyarov Abdulaziz"],"S-054":["641104","Baxtiyarov Elyor"],"S-055":["316096","Baxtiyorov Abdulaziz"],"S-056":["404840","Jumaboyev Nurali"],"S-057":["200633","Jumanazarov E’zozbek"],"S-058":["266719","Maqsudbekova Nilufar"],"S-059":["486442","Matyusupov Nurbek"],"S-060":["966436","Navruzov Nursulton"],"S-061":["172275","Otabekov Musobek"],"S-062":["893719","Qo‘chqarov Bilolbek"],"S-063":["986680","Rajabbayev Musobek"],"S-064":["474637","Raximov Rizobek"],"S-065":["308108","Sapayev Mustafo"],"S-066":["424400","Shanazarov Behruzbek"],"S-067":["672664","Shomurotov Mirjalol"],"S-068":["581552","Xamdamov Suhrobbek"],"S-069":["536665","Xursandov Feruzbek"],"S-070":["160493","Yangiboyeva Dilshoda"],"S-071":["131327","Yo‘ldashov Jonibek"],"S-072":["812073","Yusupboyeva Rahimajon"],"S-073":["146959","Abdullayev Jaloliddin"],"S-074":["921802","Alimbayev Salohiddin"],"S-075":["288564","Baxramov Umrbek"],"S-076":["462282","Baxtiyorova Zilola"],"S-077":["932688","Boxodirov Behruzbek"],"S-078":["206563","Ibadullayeva Zuhraxon"],"S-079":["890026","Jumaboyev Baxtiyor"],"S-080":["457705","Komilov Zafar"],"S-081":["840233","Maksudov Diyorbek"],"S-082":["769054","Maxsudov Polvonbek"],"S-083":["382297","Mirzakarimov Nodirbek"],"S-084":["822319","Niyozmetov Azizbek"],"S-085":["897156","Odilbekov Madaminbek"],"S-086":["686032","Otabekova Shaydo"],"S-087":["765228","O‘ktamboyev Mirjahon"],"S-088":["122652","Ravshanov Asilbek"],"S-089":["134194","Rustamov Behruzbek"],"S-090":["473346","Sadikov Hasanboy"],"S-091":["155775","Saparboyev Sardorbek"],"S-092":["385302","Sobirov Sobirjon"],"S-093":["353420","Sultannazarov Akbar"],"S-094":["257298","Urinbayeva Adiba"],"S-095":["182411","Xudayarov Doniyor"],"S-096":["527234","Xusinov Axrorbek"],"S-097":["263774","Atayev Zufar"],"S-098":["853640","Azamatov Alibek"],"S-099":["475966","Bahodirov Behruzbek"],"S-100":["986448","Bakdurdiyev Laziz"],"S-101":["199531","Dushamboev Shahjahon"],"S-102":["841090","Dushamov Ulug‘bek"],"S-103":["690494","Ergashboyev Yunusbek"],"S-104":["565391","Ergashboyeva Rayhonoy"],"S-105":["939090","Erkinov Muhammadamin"],"S-106":["364339","Kuryazov Javoxir"],"S-107":["322565","Masharipov Bekzod"],"S-108":["430112","Masharipova Mushtariy"],"S-109":["887955","Matchanov Javohir"],"S-110":["366562","Polvanazirova Nodiraxon"],"S-111":["361008","Rajabbayev Ibrat"],"S-112":["249852","Rajabboyeva Malika"],"S-113":["768933","Raximov Ne’matjon"],"S-114":["555149","Salayev Rasulbek"],"S-115":["280940","Sardorov Kamronbek"],"S-116":["695414","Shamilov Shohruh"],"S-117":["529308","Sultanbayev Akmal"],"S-118":["206259","Tuxtabayev Deniz"],"S-119":["451764","Ulug‘bekov Mironshox"],"S-120":["742045","Ulug‘bekova Mohira"],"S-121":["131156","Aminboeva Ruxshona"],"S-122":["230520","Bahodirova Mushtariybonu"],"S-123":["593776","Baxtiyarov Oybek"],"S-124":["723690","Bekmuratov Akbar"],"S-125":["833506","Davronbekov Bardiboy"],"S-126":["234627","Gul’matov Behruzbek"],"S-127":["632567","Ikromov Muhammadjon"],"S-128":["576388","Islomboev Bunyobek"],"S-129":["858944","Karimboyev Olloshukur"],"S-130":["243914","Komiljonova Shahrizoda"],"S-131":["618757","Ko‘palov Shohjahon"],"S-132":["262518","Matkarimov Odilbek"],"S-133":["841965","Otaboyev Islombek"],"S-134":["421125","Otaxonov Asadbek"],"S-135":["850976","Rustamov Nurazizbek"],"S-136":["486609","Saitjanov Abbos"],"S-137":["681779","Sa’dullayev Hasanboy"],"S-138":["252391","Sa’dullayev Husanboy"],"S-139":["118502","Shukurlayev Samadjon"],"S-140":["456538","Sobirova Guli"],"S-141":["216746","Sotimbaev Ibratbek"],"S-142":["997749","Taxirjanov Abdulaziz"],"S-143":["682655","Yangiboyeva Shahzoda"],"S-144":["216770","Yo‘ldoshev Abdulloh"],"S-145":["436851","Allaberganov Xudoybergan"],"S-146":["557503","Arslonbekov Dilmurod"],"S-147":["352256","Azadov Sanjarbek"],"S-148":["144258","Baxramov Kamronbek"],"S-149":["738312","Bobojonov O‘tkirbek"],"S-150":["448757","Duschanova Nigina"],"S-151":["469282","Iskandarov Shohruhbek"],"S-152":["934708","Komilov Javohir"],"S-153":["693928","Matmuratov Amirhon"],"S-154":["529041","Nazarov Rasulbek"],"S-155":["247125","Ozimboyev Abror"],"S-156":["394874","Ozodov Munisbek"],"S-157":["612778","O‘rozmatov Mirjalol"],"S-158":["165561","Radjapboyev Murodbek"],"S-159":["618082","Rajabboyev Shahriyor"],"S-160":["676050","Rajabov Sahriyor"],"S-161":["492544","Sadullayev Asadulloh"],"S-162":["675850","Sadullayev Jasurbek"],"S-163":["686753","Shoxnazarova Gulsanam"],"S-164":["147417","Ulug‘bekova Dinora"],"S-165":["466962","Xajiyev Xajiboy"],"S-166":["774405","Xamroyeva Nilufar"],"S-167":["551907","Xojayeva Shaxloxon"],"S-168":["602372","Yangiboeva Farangiz"],"T-01":["388715","Adolat Alimjanovna"],"T-02":["545798","Adolat Allaberganova"],"T-03":["817035","Atamurad Matnazarov"],"T-04":["439319","Bunyod Khalikberdiev"],"T-05":["843486","Clement Odera"],"T-06":["949985","Dilnoza Atadjanova"],"T-07":["724935","Donovan Solomons"],"T-08":["806169","Farhod Allaberganov"],"T-09":["267701","Farook Ali"],"T-10":["110813","Farrux Xakimov"],"T-11":["422441","Gavin Haschek"],"T-12":["332589","Hamza Otayev"],"T-13":["709342","Iqbola Ortiqova"],"T-14":["861194","Ivy Mogano"],"T-15":["610672","Ixtiyor Xudarganov"],"T-16":["950315","Jacinta Muriu"],"T-17":["566165","Kakai Wasula"],"T-18":["370188","Laila Botirova"],"T-19":["603981","Lobar Ismayilova"],"T-20":["362205","Madina Masharipova"],"T-21":["605933","Marxabo Davlatova"],"T-22":["534555","Maryanne Deguzman"],"T-23":["177946","Muyassar Maxsudovna"],"T-24":["561828","Muyassar Palvanova"],"T-25":["534672","Nargiza Khamraeva"],"T-26":["373856","Nilufar Babajanova"],"T-27":["966315","Nodirbek Xusinov"],"T-28":["520203","Otabek Ganjayev"],"T-29":["861360","Oybek Abdullayev"],"T-30":["200778","Paul Wangui"],"T-31":["611507","Ramazon Ruzimov"],"T-32":["115464","Rashid Rajapov"],"T-33":["617602","Reyno Abasolo"],"T-34":["144495","Sarvar Sharipov"],"T-35":["110430","Sattorbek Yo‘ldoshev"],"T-36":["286855","Sevara Norbaeva"],"T-37":["625214","Shahlo Ibragimova"],"T-38":["600255","Shirin Bayjanova"],"T-39":["860005","Shohruh Madrimov"],"T-40":["937117","Shohsura Shavkatova"],"T-41":["950248","Shoira Gulamova"],"T-42":["308512","Shujaat Khan"],"T-43":["989230","Silondiwe Mathebula"],"T-44":["626162","Soxiba Babanazarova"],"T-45":["239526","Stephan Safari"],"T-46":["127994","Vaisbek Atanazarov"],"T-47":["559110","Yullrich Cloete"],"T-48":["205272","Zafar Ismoilov"],"T-49":["826675","Zilola Raximberganova"]};
/*</pins>*/
function seedPins(d) {
  if ((d.pinSeed || 0) >= PIN_SEED) return d;
  const people = d.people.map((p) => { const given = PINS[p.no]; return given && given[1] === p.enName ? { ...p, pin: given[0] } : p; });   // the name must match too: a number is never enough
  return { ...d, people, pinSeed: PIN_SEED };
}
// The booking rules. The page uses the very same lines (build-netlify.py copies them), so the desk, a reader's
// browser and this server can never disagree about who is first in a queue or when a set-aside book lapses.
/*<holdcode>*/
const HOLD = { limit: 2, shelfDays: 3, perDay: 20, keepDays: 90, minDays: 1, maxDays: 60 };   // bookings one reader may have at a time; days a set-aside book waits; bookings one reader may make in a day; days a finished booking stays on record; the fewest and the most days a reader may ask to keep the book
const holdDay = (iso, n) => { const d = new Date(`${iso}T12:00:00Z`); d.setUTCDate(d.getUTCDate() + n); return d.toISOString().slice(0, 10); };
const holdLive = (r) => r.status === 'PENDING' || r.status === 'READY';
/** How long a reader asks to keep a book they book: a whole number of days within the limits, or 0 when none was given. */
const holdDays = (n) => (Number.isInteger(n) && n >= HOLD.minDays && n <= HOLD.maxDays ? n : 0);
/** A copy that is free goes to the first reader waiting for its title, counted from the day `from`; with nobody waiting it is back on the shelf. */
function holdRoute(d, copy, from) {
  const next = d.reservations.find((r) => r.bookId === copy.bookId && r.status === 'PENDING');
  if (!next) { copy.status = 'AVAILABLE'; return null; }
  Object.assign(next, { status: 'READY', copyId: copy.id, readyOn: from, holdExpiresOn: holdDay(from, HOLD.shelfDays) });
  copy.status = 'ON_HOLD';
  return next;
}
/** What only the calendar decides: a set-aside book nobody collected in time lapses and its copy moves on to the next reader. True when anything changed. */
function holdSweep(d, today) {
  let changed = false;
  for (let guard = 0; guard < 2000; guard++) {
    const late = d.reservations.find((r) => r.status === 'READY' && r.holdExpiresOn && r.holdExpiresOn < today);
    if (!late) break;
    late.status = 'EXPIRED'; changed = true;
    const copy = d.copies.find((c) => c.id === late.copyId);
    if (copy && copy.status === 'ON_HOLD') holdRoute(d, copy, holdDay(late.holdExpiresOn, 1));   // the next reader's days start the morning after
  }
  for (const r of d.reservations) {   // a reader in a queue while a copy stands free on the shelf: it is theirs
    if (r.status !== 'PENDING' || d.reservations.find((x) => x.bookId === r.bookId && x.status === 'PENDING') !== r) continue;
    const free = d.copies.find((c) => c.bookId === r.bookId && c.status === 'AVAILABLE');
    if (free) { holdRoute(d, free, today); changed = true; }
  }
  const old = holdDay(today, -HOLD.keepDays);   // bookings that ended long ago are dropped, so the list never grows without end
  for (let i = d.reservations.length - 1; i >= 0; i--) {
    const r = d.reservations[i];
    if (!holdLive(r) && r.day && r.day < old) { d.reservations.splice(i, 1); changed = true; }
  }
  return changed;
}
/** Why this reader cannot book this title today, or '' when they can. */
function holdProblem(d, personId, bookId, today) {
  const p = d.people.find((x) => x.id === personId), b = d.books.find((x) => x.id === bookId);
  if (!p || !b) return 'gone';
  if (p.active === false) return 'inactive';
  const mine = d.reservations.filter((r) => r.studentId === personId && holdLive(r));
  if (mine.some((r) => r.bookId === bookId)) return 'twice';
  const ofTitle = d.copies.filter((c) => c.bookId === bookId && c.status !== 'LOST' && c.status !== 'WITHDRAWN');
  if (!ofTitle.length) return 'none';
  const out = d.loans.filter((l) => l.studentId === personId && l.status === 'ACTIVE');
  if (out.some((l) => ofTitle.some((c) => c.id === l.copyId))) return 'has';
  if (out.some((l) => l.dueDate < today)) return 'overdue';
  if (mine.length >= HOLD.limit) return 'limit';
  if (d.reservations.filter((r) => r.studentId === personId && r.day === today).length >= HOLD.perDay) return 'often';   // booking and cancelling over and over
  return '';
}
/** Book a title. A copy on the shelf is set aside at once; otherwise the reader takes the next place in the queue. days: how long the reader would like to keep it. */
function holdPlace(d, personId, bookId, today, id, at, days) {
  const r = { id, bookId, studentId: personId, status: 'PENDING', copyId: null, holdExpiresOn: null, at, day: today };   // at: the moment; day: the school's date
  if (holdDays(days)) r.days = days;
  d.reservations.push(r);
  if (d.reservations.find((x) => x.bookId === bookId && x.status === 'PENDING') === r) {
    const free = d.copies.find((c) => c.bookId === bookId && c.status === 'AVAILABLE');
    if (free) holdRoute(d, free, today);
  }
  return r;
}
/** Give a booking up. A copy that was set aside goes to the next reader in the queue, or back on the shelf. */
function holdCancel(d, id, today) {
  const r = id && typeof id === 'object' ? id : d.reservations.find((x) => String(x.id) === String(id));
  if (!r || !holdLive(r)) return null;
  const wasReady = r.status === 'READY';
  r.status = 'CANCELLED';
  if (wasReady) { const copy = d.copies.find((c) => c.id === r.copyId); if (copy && copy.status === 'ON_HOLD') holdRoute(d, copy, today); }
  return r;
}
/*</holdcode>*/
/*<actcode>*/
// More days on a loan, reading set for a class, a reader's own goal and code, and the activity log. Like the booking rules,
// these lines work on plain library data, and build-netlify.py copies them word for word into the server part.
const ACT = { renewMax: 14, renewTimes: 2, goalMax: 20, keepDays: 30, logMax: 1500, assignMaxDays: 120, assignPerPerson: 60, feedDays: 30, likeMax: 6000, picChars: 120000 };   // most days a reader may ask for; renewals a loan may have; answered requests and past reading stay this many days
// The library's own rules, chosen by the librarian at the desk and kept in the document (data.settings). The same limits as on the page.
const SETTINGS_DEF = { loanDays: 14, maxLoanDays: 0, renewalDays: 14, maxRenewals: 2, shelfDays: 3, holdLimit: 2, holdMaxDays: 60 };
const SETTINGS_RANGE = { loanDays: [1, 3650], maxLoanDays: [0, 3650], renewalDays: [1, 365], maxRenewals: [0, 20], shelfDays: [1, 30], holdLimit: [1, 20], holdMaxDays: [1, 3650] };
const cleanSettings = (x) => Object.fromEntries(Object.entries(SETTINGS_DEF).map(([k, d]) => { const n = Number(x && x[k]), [a, b] = SETTINGS_RANGE[k]; return [k, Number.isInteger(n) && n >= a && n <= b ? n : d]; }));
function useSettings(x) {
  const c = cleanSettings(x);
  Object.assign(HOLD, { shelfDays: c.shelfDays, limit: c.holdLimit, maxDays: c.holdMaxDays });
  Object.assign(ACT, { renewMax: c.renewalDays, renewTimes: c.maxRenewals });
  return c;
}
const actList = (d, k) => (Array.isArray(d[k]) ? d[k] : (d[k] = []));
/** One line in the activity log: when, who, what, and the two details. The oldest lines fall off the end. */
function logAdd(d, at, by, k, a, b) {
  const log = actList(d, 'log');
  log.push({ at, by: String(by || ''), k, a: String(a === undefined || a === null ? '' : a), b: String(b === undefined || b === null ? '' : b) });
  if (log.length > ACT.logMax) log.splice(0, log.length - ACT.logMax);
}
const actName = (d, personId) => { const p = d.people.find((x) => x.id === personId); return p ? `${p.enName}${p.no ? ` (${p.no})` : ''}` : ''; };
const actTitle = (d, bookId) => { const b = d.books.find((x) => x.id === bookId); return b ? b.enTitle : ''; };
const actLoanTitle = (d, loanId) => { const l = d.loans.find((x) => x.id === loanId), c = l && d.copies.find((x) => x.id === l.copyId); return c ? `${actTitle(d, c.bookId)} [${c.barcode}]` : ''; };
/** Why this reader cannot ask for more days on this loan today, or '' when they can. */
function renewProblem(d, personId, loanId, days, today) {
  const l = d.loans.find((x) => x.id === loanId && x.studentId === personId && x.status === 'ACTIVE');
  if (!l) return 'gone';
  if (!Number.isInteger(days) || days < 1 || days > ACT.renewMax) return 'bad';
  if (l.dueDate < today) return 'overdue';
  if ((l.renewals || 0) >= ACT.renewTimes) return 'used';
  if (actList(d, 'requests').some((r) => r.loanId === loanId && r.status === 'PENDING')) return 'asked';
  const c = d.copies.find((x) => x.id === l.copyId);
  if (c && d.reservations.some((r) => r.bookId === c.bookId && r.status === 'PENDING')) return 'queue';
  return '';
}
function renewAsk(d, personId, loanId, days, today, id, at) {
  const r = { id, kind: 'renew', loanId, studentId: personId, days, status: 'PENDING', at, day: today };
  actList(d, 'requests').push(r);
  return r;
}
/** The desk answers a request: yes moves the due date on by the days asked for (from today when the day has passed), no leaves the loan alone. */
function renewDecide(d, id, yes, today, at) {
  const r = actList(d, 'requests').find((x) => String(x.id) === String(id) && x.status === 'PENDING');
  if (!r) return null;
  const l = d.loans.find((x) => x.id === r.loanId && x.status === 'ACTIVE');
  if (yes && l) { l.dueDate = holdDay(l.dueDate > today ? l.dueDate : today, r.days); l.renewals = (l.renewals || 0) + 1; r.newDue = l.dueDate; }
  Object.assign(r, { status: yes && l ? 'APPROVED' : 'DECLINED', decidedAt: at, decidedOn: today });
  return r;
}
/** Why reading cannot be set like this, or ''. by: the teacher's id, or 0 for the desk. Classes are whole grades, as everywhere. */
function assignProblem(d, by, bookId, classes, from, to) {
  if (by) { const p = d.people.find((x) => x.id === by); if (!p || p.kind !== 'teacher' || p.active === false) return 'who'; }
  if (!d.books.some((b) => b.id === bookId)) return 'gone';
  if (!Array.isArray(classes) || !classes.length || classes.length > 12 || classes.some((c) => typeof c !== 'string' || !c || c.length > 10)) return 'bad';
  const date = /^\d{4}-\d{2}-\d{2}$/;
  if (typeof from !== 'string' || typeof to !== 'string' || !date.test(from) || !date.test(to) || to < from || holdDay(from, ACT.assignMaxDays) < to) return 'dates';
  if (actList(d, 'assignments').filter((a) => a.by === by).length >= ACT.assignPerPerson) return 'many';
  return '';
}
/** A code a reader may choose: six digits, not all the same and not a run such as 123456. Returns '' when it will do. */
function pinFault(code) {
  if (!/^\d{6}$/.test(code)) return 'digits';
  const ds = [...code].map(Number);
  return new Set(code).size === 1 || ds.every((x, i) => i === 0 || x - ds[i - 1] === 1) || ds.every((x, i) => i === 0 || ds[i - 1] - x === 1) ? 'easy' : '';
}
/** The loan a post in the reading feed is about, when there may be such a post: 'b12' = loan 12 was borrowed, 'f12' = it was read and returned.
    A reader who switched the feed off has no posts. */
function feedLoan(d, k) {
  if (typeof k !== 'string' || !/^[bf]\d{1,9}$/.test(k)) return null;
  const l = d.loans.find((x) => x.id === Number(k.slice(1)));
  if (!l || (k[0] === 'f' && l.status !== 'RETURNED')) return null;
  const p = d.people.find((x) => x.id === l.studentId);
  return p && !p.hide ? l : null;
}
/** One step by a signed-in reader (e = { kind, id, … }), done on the library and written in the log. Returns '' when done, or why not. */
function actApply(d, personId, e, today, at) {
  const who = actName(d, personId);
  if (e.kind === 'renew') {
    if (actList(d, 'requests').some((r) => String(r.id) === String(e.id))) return 'twice';
    const why = renewProblem(d, personId, e.loanId, e.days, today);
    if (why) return why;
    renewAsk(d, personId, e.loanId, e.days, today, e.id, at);
    logAdd(d, at, who, 'renew-ask', actLoanTitle(d, e.loanId), `+${e.days}`);
    return '';
  }
  if (e.kind === 'unrenew') {
    const list = actList(d, 'requests'), i = list.findIndex((r) => String(r.id) === String(e.id) && r.studentId === personId && r.status === 'PENDING');
    if (i < 0) return 'gone';
    logAdd(d, at, who, 'renew-drop', actLoanTitle(d, list[i].loanId), '');
    list.splice(i, 1);
    return '';
  }
  if (e.kind === 'holddays') {   // a reader changes how long they would like a book they have booked; their place in the queue stays
    const r = d.reservations.find((x) => String(x.id) === String(e.id) && x.studentId === personId && holdLive(x));
    if (!r) return 'gone';
    if (!holdDays(e.days)) return 'bad';
    r.days = e.days;
    logAdd(d, at, who, 'hold-days', actTitle(d, r.bookId), `${e.days} days`);
    return '';
  }
  if (e.kind === 'like') {   // a heart on a post, or taking it back; saying the same thing twice changes nothing
    const likes = actList(d, 'likes'), i = likes.findIndex((x) => x.k === e.k && x.by === personId);
    if (e.on === false) { if (i >= 0) likes.splice(i, 1); return ''; }
    if (!d.people.some((x) => x.id === personId) || !feedLoan(d, e.k)) return 'gone';
    if (i < 0) { likes.push({ k: e.k, by: personId }); if (likes.length > ACT.likeMax) likes.splice(0, likes.length - ACT.likeMax); }
    return '';
  }
  if (e.kind === 'pic') {   // a reader's profile picture: v says which stored picture it is, '' takes it away. Only a page running on its own keeps the picture itself here (local).
    const p = d.people.find((x) => x.id === personId), v = typeof e.v === 'string' ? e.v : null;
    if (!p || v === null) return 'bad';
    if (v && !/^[a-z0-9]{8,24}$/.test(v) && !(e.local === true && v.length <= ACT.picChars && /^data:image\/jpeg;base64,[A-Za-z0-9+/=]+$/.test(v))) return 'bad';
    if (v) p.pic = v; else delete p.pic;
    d.picRev = (Number(d.picRev) || 0) + 1;
    logAdd(d, at, who, 'pic', '', v ? 'new' : 'removed');
    return '';
  }
  if (e.kind === 'feed') {   // a reader chooses whether their books are posted in the reading feed
    const p = d.people.find((x) => x.id === personId);
    if (!p) return 'bad';
    if (e.on === false) p.hide = true; else delete p.hide;
    return '';
  }
  if (e.kind === 'goal') {
    const p = d.people.find((x) => x.id === personId);
    if (!p || !Number.isInteger(e.n) || e.n < 1 || e.n > ACT.goalMax) return 'bad';
    p.goal = e.n;
    return '';
  }
  if (e.kind === 'assign') {
    if (actList(d, 'assignments').some((a) => String(a.id) === String(e.id))) return 'twice';
    const why = assignProblem(d, personId, e.bookId, e.classes, e.from, e.to);
    if (why) return why;
    actList(d, 'assignments').push({ id: e.id, bookId: e.bookId, classes: e.classes.slice(), from: e.from, to: e.to, label: String(e.label || '').slice(0, 20), by: personId, at });
    logAdd(d, at, who || 'Desk', 'assign', actTitle(d, e.bookId), `${e.classes.join(', ')} · ${e.from} – ${e.to}`);
    return '';
  }
  if (e.kind === 'unassign') {   // a teacher removes their own; the desk (personId 0) removes any
    const list = actList(d, 'assignments'), i = list.findIndex((a) => String(a.id) === String(e.id) && (!personId || a.by === personId));
    if (i < 0) return 'gone';
    logAdd(d, at, who || 'Desk', 'unassign', actTitle(d, list[i].bookId), list[i].classes.join(', '));
    list.splice(i, 1);
    return '';
  }
  if (e.kind === 'pin') {
    const p = d.people.find((x) => x.id === personId);
    if (!p || String(p.pin) !== String(e.old)) return 'wrong';
    const fault = pinFault(String(e.pin));
    if (fault) return fault;
    if (String(e.pin) === String(e.old)) return 'same';
    p.pin = String(e.pin);
    logAdd(d, at, who, 'pin-self', '', '');
    return '';
  }
  return 'bad';
}
/** What only the calendar decides: a request for a loan that has ended is dropped, and answered requests and reading whose dates have passed leave the record after a while. True when anything changed. */
function actSweep(d, today) {
  let changed = false;
  const old = holdDay(today, -ACT.keepDays), reqs = actList(d, 'requests'), set = actList(d, 'assignments');
  for (let i = reqs.length - 1; i >= 0; i--) {
    const r = reqs[i], l = d.loans.find((x) => x.id === r.loanId);
    if (r.status === 'PENDING' ? !l || l.status !== 'ACTIVE' : (r.decidedOn || r.day || '') < old) { reqs.splice(i, 1); changed = true; }
  }
  for (let i = set.length - 1; i >= 0; i--) if (set[i].to < old || !d.books.some((b) => b.id === set[i].bookId)) { set.splice(i, 1); changed = true; }
  const likes = actList(d, 'likes');
  if (likes.length) {   // a like goes when its post has left the feed, or the loan behind it is no longer there
    const gone = holdDay(today, -(ACT.feedDays + 5)), byId = new Map(d.loans.map((l) => [l.id, l]));
    for (let i = likes.length - 1; i >= 0; i--) {
      const k = String(likes[i].k || ''), l = byId.get(Number(k.slice(1))), when = l && (k[0] === 'f' ? l.returnedAt : l.issuedAt);
      if (!when || new Date(when).toISOString().slice(0, 10) < gone) { likes.splice(i, 1); changed = true; }
    }
  }
  return changed;
}
/*</actcode>*/
function startData() {
  const people = [];
  const add = (kind, no, name, cls) => people.push({ id: people.length + 1, kind, no, card: '', enName: name, uzName: name, cls, active: true, email: '' });
  ROSTER.classes.forEach(([cls, names]) => names.forEach((name) => add('student', `S-${String(people.length + 1).padStart(3, '0')}`, name, cls)));
  ROSTER.teachers.forEach((name, i) => add('teacher', `T-${String(i + 1).padStart(2, '0')}`, name, ''));
  return seedFunds(seedCats(seedHouses(seedPins(mergeCatalog({ people, books: [], copies: [], loans: [], reservations: [], nextLoanId: 1, seed: 0 })))));
}
/** The saved library, or the starting list while nothing has been saved yet. A saved library with nobody in it gets the people,
    and one saved before the school's books were added gets the books. Loans and everything typed in at the desk stay as they are. */
function withStart(doc) {
  if (!doc) return { rev: 0, data: { ...startData(), requests: [], assignments: [], likes: [], log: [] } };
  let data = doc.data;
  if (data.people.length === 0 && ROSTER.classes.length) data = { ...data, people: startData().people };
  data = seedFunds(seedCats(seedHouses(seedPins(mergeCatalog(data)))));   // the books, the codes on the slips, the school's houses and the books' categories, each added once
  data.reservations.forEach((r, i) => { if (r.id === undefined || r.id === null) r.id = `o${i + 1}`; });   // reservations from an old backup get the same ids the page gives them
  MORE.forEach((k) => { if (!Array.isArray(data[k])) data[k] = []; });   // a library saved before these lists existed
  useSettings(data.settings);   // every answer works with the librarian's own limits
  return data === doc.data ? doc : { ...doc, data };
}

// ---- the library document: { rev, savedAt, data: { people, books, copies, loans, reservations, requests, assignments, log, nextLoanId, seed }, journal }
// journal: one line per revision, newest last: { rev, op: 'reserve' | 'cancel' | 'act', … } for a reader's step, { rev, op: 'desk', by } for a desk save.
const LISTS = ['people', 'books', 'copies', 'loans', 'reservations'];
const validData = (d) => !!d && typeof d === 'object' && LISTS.every((k) => Array.isArray(d[k]));
const MORE = ['requests', 'assignments', 'likes', 'log', 'online'];   // lists added later: a library saved before them simply has none yet
const cleanData = (d) => ({ ...Object.fromEntries(LISTS.map((k) => [k, d[k]])), ...Object.fromEntries(MORE.map((k) => [k, Array.isArray(d[k]) ? (k === 'online' ? d[k].map(onlineClean).filter(Boolean).slice(0, ONLINE_MAX) : d[k]) : []])), nextLoanId: Number(d.nextLoanId) || 1, seed: Number(d.seed) || 0, pinSeed: Number(d.pinSeed) || 0, houseSeed: Number(d.houseSeed) || 0, catSeed: Number(d.catSeed) || 0, fundSeed: Number(d.fundSeed) || 0, picRev: Number(d.picRev) || 0, settings: cleanSettings(d.settings) });
/** What readers get: only the people who have borrowed, reserved or asked for something, with name, class and house, and no e-mail
    addresses or card codes. The activity log stays with the desk. Houses are given as sizes only: how many students each one has. */
function publicData(d) {
  const borrowers = new Set([...d.loans, ...d.reservations, ...(d.requests || [])].map((x) => x.studentId));
  (d.online || []).forEach((o) => { if (o.by && o.status === 'approved') borrowers.add(o.by); });   // who shared a book is named on it
  const shown = ({ id, kind, no, enName, uzName, cls, active, goal, house, grad, hide, job }) => ({ id, kind, no, enName, uzName, cls, active, goal, house, grad, hide, ...(job ? { job } : {}) });   // nor which picture they have: that is for signed-in readers (see pics)   // never the code, the e-mail or the card
  const loan = ({ id, copyId, studentId, issuedAt, dueDate, returnedAt, status, renewals, daysLate, conditionIn, conditionOut }) => ({ id, copyId, studentId, issuedAt, dueDate, returnedAt, status, renewals, daysLate, ...(conditionIn === 'DAMAGED' && conditionOut !== 'DAMAGED' ? { pen: true } : {}) });   // no override reasons, fines or condition notes: only that points were taken off for damage
  const { log, ...rest } = d;
  const houses = {};
  const classes = {};   // and each class: the ranking shows every class with its size, not only the readers the page knows
  d.people.forEach((p) => { if (p.kind === 'student' && p.house && p.active !== false) houses[p.house] = (houses[p.house] || 0) + 1; });
  d.people.forEach((p) => { if (p.kind === 'student' && p.cls && p.active !== false) classes[p.cls] = (classes[p.cls] || 0) + 1; });
  const online = (d.online || []).filter((o) => o.status === 'approved').map(({ note, seenAt, ...o }) => o);   // only what the librarian made public; a reader sees their own waiting books through /online?op=mine
  return { ...rest, online, people: d.people.filter((p) => borrowers.has(p.id) || p.goal || p.hide).map(shown), loans: d.loans.map(loan), houses, classes };
}
/** The library as it stands today: holds nobody collected in time have lapsed. Nothing is saved by looking. */
function current(stored) {
  const doc = withStart(stored);
  holdSweep(doc.data, today());
  actSweep(doc.data, today());
  return doc;
}

async function read(req, url, s) {
  const full = url.searchParams.get('full') === '1', zip = url.searchParams.get('z') === '1', since = url.searchParams.get('since');
  if (full && !(await signedIn(req, s))) return json({ error: 'auth' }, 401);
  let stored = await s.getWithMetadata('doc', { type: 'json' });
  if (stored && stored.data && stored.data.data && (stored.data.data.fundSeed || 0) < FUND_SEED) {
    // the school's lists just arrived: they are saved once as a revision of their own, so every device sees a new revision and fetches them
    const old = stored.data, seeded = withStart(old), savedAt = new Date().toISOString(), next = { rev: old.rev + 1, savedAt, data: cleanData(seeded.data), journal: [...(old.journal || []), { rev: old.rev + 1, at: savedAt, op: 'lists' }].slice(-JOURNAL) };
    await keepSnapshot(s, old);
    const put = await s.setJSON('doc', next, { onlyIfMatch: stored.etag });
    if (!put || put.modified !== false) stored = { data: next };
  }
  const doc = current(stored ? stored.data : null), rev = doc.rev;
  if (full) return since !== null && Number(since) === rev ? json({ app: 'library-circulation', rev, unchanged: true, full: true }) : json({ app: 'library-circulation', ver: SERVER_VER, rev, data: doc.data, full: true }, 200, {}, zip);
  const cache = { 'cache-control': 'public, max-age=0, must-revalidate', 'netlify-cdn-cache-control': `public, max-age=${PUBLIC_CACHE_SECONDS}` };
  if (since !== null && Number(since) === rev) return json({ app: 'library-circulation', rev, unchanged: true }, 200, cache);
  return json({ app: 'library-circulation', ver: SERVER_VER, rev, data: publicData(doc.data) }, 200, cache, zip);
}

/** The library as it was before today's first change, kept for 30 days. The copy is uploaded only when today's does not exist yet. */
async function keepSnapshot(s, doc) {
  const key = `snap-${today()}`;
  try {
    if (await s.getMetadata(key)) return;
    await s.setJSON(key, doc, { onlyIfNew: true });
    const old = `snap-${holdDay(today(), -30)}`, list = await s.list({ prefix: 'snap-' });
    for (const b of (list && list.blobs) || []) if (b.key < old) await s.delete(b.key);
  } catch (e) { console.error('snapshot failed:', e); }   // a safety copy must never stop a save
}

/** One step by a signed-in reader. It is applied to the newest library and saved; if someone else saved in the same instant, it is tried again. */
async function readerStep(req, url, s, step) {
  const zip = url.searchParams.get('z') === '1', key = await secret(s);
  let body = null; try { body = await req.json(); } catch (_) { /* not JSON */ }
  if (step === act && body && body.op === 'pin') {   // changing the code asks for the old one: its tries are counted like sign-in tries, so it cannot be guessed from an open session
    const who = /^Reader (\d{1,9})\./.exec(req.headers.get('authorization') || '');
    const wait = who ? await countTry(s, `rpin-${who[1]}`, LIMITS.who, Date.now()) : 0;
    if (wait) return json({ error: 'wait', wait }, 429);
  }
  for (let attempt = 0; attempt < 6; attempt++) {
    const cur = await s.getWithMetadata('doc', { type: 'json' });
    const stored = cur ? cur.data : null, doc = withStart(stored), data = doc.data, day = today(), rev = doc.rev + 1;
    const me = readerOf(req, data, key);
    if (!me) return json({ error: 'auth' }, 401);
    if (stored && attempt === 0) await keepSnapshot(s, stored);   // before anything changes
    holdSweep(data, day); actSweep(data, day);
    const done = step(data, me, body || {}, day, rev);
    if (done.error) return json({ error: done.error }, done.error === 'bad' ? 400 : 409);
    const savedAt = new Date().toISOString();
    const next = { rev, savedAt, data: cleanData(data), journal: [...((stored && stored.journal) || []), { rev, at: savedAt, ...done.entry }].slice(-JOURNAL) };
    const put = await s.setJSON('doc', next, cur ? { onlyIfMatch: cur.etag } : { onlyIfNew: true });
    if (!put || put.modified !== false) {
      const fresh = {};
      if (done.newToken) { fresh.exp = Date.now() + READER_DAYS * 24 * 3600 * 1000; fresh.token = `${me.id}.${fresh.exp}.${readerSign(me, fresh.exp, key)}`; }   // the code is part of the sign-in: this device carries on with the new one
      if (done.entry && done.entry.op === 'act' && done.entry.kind === 'pic') await dropPics(s, me.id, done.entry.v);   // the pictures this reader had before are deleted
      if (body && body.light === true && !done.newToken) return json({ app: 'library-circulation', rev, light: true });   // a like: the page already shows it and needs no copy of the library back
      return json({ app: 'library-circulation', ver: SERVER_VER, rev, data: publicData(next.data), hold: done.hold || null, ...fresh }, 200, {}, zip);
    }
  }
  return json({ error: 'busy' }, 503);
}
const reserve = (d, me, body, day, rev) => {
  const bookId = Number(body.bookId);
  if (!Number.isInteger(bookId)) return { error: 'bad' };
  const asked = body.days !== undefined && body.days !== null, days = asked ? Number(body.days) : 0;   // how long the reader would like the book; a page from before this was added sends none
  if (asked && !holdDays(days)) return { error: 'bad' };
  const problem = holdProblem(d, me.id, bookId, day);
  if (problem) return { error: problem };
  const id = `h${rev}-${randomBytes(3).toString('hex')}`, at = new Date().toISOString(), r = holdPlace(d, me.id, bookId, day, id, at, days);
  logAdd(d, at, actName(d, me.id), 'reserve', actTitle(d, bookId), `${r.status === 'READY' ? 'set aside' : 'queue'}${r.days ? ` · ${r.days} days` : ''}`);
  return { entry: { op: 'reserve', id, personId: me.id, bookId, ...(r.days ? { days: r.days } : {}) }, hold: { id, status: r.status, holdExpiresOn: r.holdExpiresOn, days: r.days || 0 } };
};
const unreserve = (d, me, body, day) => {
  const r = d.reservations.find((x) => String(x.id) === String(body.id) && x.studentId === me.id);
  if (!r || !holdLive(r)) return { error: 'gone' };
  holdCancel(d, r, day);   // this very reservation, found by id AND owner
  logAdd(d, new Date().toISOString(), actName(d, me.id), 'hold-cancel', actTitle(d, r.bookId), '');
  return { entry: { op: 'cancel', id: r.id, personId: me.id }, hold: { id: r.id, status: r.status } };
};
/** Everything else a signed-in reader may do: more days on a loan, a goal, their own code; for a teacher, reading for classes.
    What may be asked, and by whom, is decided in actApply, the same lines the page uses. */
const ACT_KINDS = ['renew', 'unrenew', 'goal', 'assign', 'unassign', 'pin', 'holddays', 'like', 'feed', 'pic'];
const act = (d, me, body, day, rev) => {
  const kind = String(body.op || '');
  if (!ACT_KINDS.includes(kind)) return { error: 'bad' };
  const e = { kind, id: kind === 'renew' || kind === 'assign' ? `a${rev}-${randomBytes(3).toString('hex')}` : String(body.id || '').slice(0, 40) };
  if (kind === 'renew') Object.assign(e, { loanId: Number(body.loanId), days: Number(body.days) });
  if (kind === 'goal') e.n = Number(body.n);
  if (kind === 'holddays') e.days = Number(body.days);
  if (kind === 'like') Object.assign(e, { k: String(body.k || '').slice(0, 12), on: body.on !== false });
  if (kind === 'feed') e.on = body.on !== false;
  if (kind === 'pic') e.v = typeof body.v === 'string' ? body.v.slice(0, 24) : '';   // only ever the name of a stored picture, never a picture
  if (kind === 'assign') Object.assign(e, { bookId: Number(body.bookId), classes: Array.isArray(body.classes) ? body.classes.slice(0, 12).map((c) => String(c).slice(0, 10)) : null, from: body.from, to: body.to, label: String(body.label || '').slice(0, 20) });
  if (kind === 'pin') Object.assign(e, { old: String(body.old || '').replace(/\D/g, '').slice(0, 12), pin: String(body.pin || '').replace(/\D/g, '').slice(0, 12) });
  const why = actApply(d, me.id, e, day, new Date().toISOString());
  if (why) return { error: why };
  return { entry: { op: 'act', personId: me.id, ...e }, newToken: kind === 'pin' };
};
/** Do the readers' steps again on a copy of the library that was saved without them. A step that no longer makes sense is left out. */
function replay(d, steps, day) {
  holdSweep(d, day);
  for (const e of steps) {
    if (e.op === 'reserve') {
      if (d.reservations.some((r) => String(r.id) === String(e.id))) continue;
      if (['gone', 'inactive', 'twice', 'none', 'has'].includes(holdProblem(d, e.personId, e.bookId, day))) continue;
      const r = holdPlace(d, e.personId, e.bookId, day, e.id, e.at, e.days);
      logAdd(d, e.at, actName(d, e.personId), 'reserve', actTitle(d, e.bookId), `${r.status === 'READY' ? 'set aside' : 'queue'}${r.days ? ` · ${r.days} days` : ''}`);
    } else if (e.op === 'cancel') {
      const r = d.reservations.find((x) => String(x.id) === String(e.id) && x.studentId === e.personId);
      if (r && holdCancel(d, r, day)) logAdd(d, e.at, actName(d, e.personId), 'hold-cancel', actTitle(d, r.bookId), '');
    } else if (e.op === 'act') actApply(d, e.personId, e, day, e.at);   // refuses by itself what no longer makes sense
    else if (e.op === 'online' && e.item) {   // a book a reader shared while the desk had its copy open
      if (!Array.isArray(d.online)) d.online = [];
      const item = onlineClean(e.item);
      if (item && !d.online.some((o) => o.id === item.id)) { d.online.unshift(item); logAdd(d, e.at, actName(d, e.personId), 'online-add', item.title, item.author); }
    } else if (e.op === 'online-drop') {
      if (Array.isArray(d.online)) d.online = d.online.filter((o) => !(o.id === e.id && o.by === e.personId && o.status !== 'approved'));
    }
  }
  holdSweep(d, day); actSweep(d, day);
  if (Array.isArray(d.log)) d.log.sort((a, b) => (a.at < b.at ? -1 : a.at > b.at ? 1 : 0));   // the readers' lines go back to their place in time
}

async function write(req, url, s) {
  if (!(await signedIn(req, s))) return json({ error: 'auth' }, 401);
  const zip = url.searchParams.get('z') === '1';
  let text = '';
  if ((req.headers.get('content-type') || '').includes('gzip')) {   // the page packed the library before sending it
    const buf = Buffer.from(await req.arrayBuffer());
    if (buf.length > MAX_BYTES) return json({ error: 'too-big' }, 413);
    try { text = gunzipSync(buf, { maxOutputLength: MAX_BYTES + 1 }).toString('utf8'); }
    catch (e) { return e && e.code === 'ERR_BUFFER_TOO_LARGE' ? json({ error: 'too-big' }, 413) : json({ error: 'bad-gzip' }, 400); }
  } else text = await req.text();
  if (text.length > MAX_BYTES) return json({ error: 'too-big' }, 413);
  let body = null; try { body = JSON.parse(text); } catch (_) { /* not JSON */ }
  if (!body || !validData(body.data)) return json({ error: 'bad-data' }, 400);
  const by = (req.headers.get('x-desk') || '').slice(0, 40);              // which open desk page is saving
  const seq = Number(req.headers.get('x-desk-seq')) || 0;                 // and which of its saves this is
  const conflict = (d) => json({ error: 'conflict', rev: d ? d.rev : 0, data: d ? current(d).data : null }, 409, {}, zip);
  for (let attempt = 0; attempt < 4; attempt++) {
    const stored = await s.getWithMetadata('doc', { type: 'json' });
    const doc = stored ? stored.data : null, rev = doc ? doc.rev : 0, base = Number(body.rev) || 0, journal = (doc && doc.journal) || [];
    const data = cleanData(body.data);
    // A save that was given up on (a slow line) can still arrive after the newer one that replaced it. It must not win.
    const mine = by ? journal.filter((e) => e.op === 'desk' && e.by === by).pop() : null;
    if (mine && seq && mine.seq && seq <= mine.seq) return conflict(doc);
    let merged = false;
    if (base !== rev) {
      // The desk saved a copy that is some revisions old. That is fine when every revision since was a reader's step
      // (done again below, on the desk's copy) or this same desk's own earlier save (already inside its copy).
      const since = journal.filter((e) => e.rev > base);
      const mergeable = base < rev && since.length === rev - base && since.every((e) => e.op !== 'desk' || (by && e.by === by));
      if (!mergeable) return conflict(doc);                               // another desk saved first
      replay(data, since.filter((e) => e.op !== 'desk'), today());
      merged = true;
    } else { const a = holdSweep(data, today()), b = actSweep(data, today()); if (a || b) merged = true; }   // e.g. new copies of a title someone is queued for: the desk gets the result back
    if (doc && attempt === 0) await keepSnapshot(s, doc);
    const savedAt = new Date().toISOString();
    const next = { rev: rev + 1, savedAt, data, journal: [...journal, { rev: rev + 1, at: savedAt, op: 'desk', by, seq }].slice(-JOURNAL) };
    const done = await s.setJSON('doc', next, stored ? { onlyIfMatch: stored.etag } : { onlyIfNew: true });
    if (done && done.modified === false) continue;                        // someone saved in the same instant: look again
    return merged ? json({ rev: next.rev, savedAt, merged: true, data }, 200, {}, zip) : json({ rev: next.rev, savedAt });
  }
  return json({ error: 'busy' }, 503);                                    // lost the race four times: the page keeps the change and sends it again
}

/** Cover pictures live beside the library, one small JPEG per book, so the library itself stays light. A book remembers only the
    version of its picture (book.cover), which is part of the address, so a browser may keep a picture for good. */
async function cover(req, url, s) {
  const id = Number(url.searchParams.get('id'));
  if (!Number.isInteger(id) || id < 1) return json({ error: 'bad' }, 400);
  if (req.method === 'GET') {
    const img = await s.get(`cover-${id}`, { type: 'arrayBuffer' });
    if (!img || !img.byteLength) return new Response(null, { status: 204, headers: { 'cache-control': 'no-store' } });   // no picture (not a 404: Netlify would answer that one with something else)
    return new Response(img, { headers: { 'content-type': 'image/jpeg', 'cache-control': 'public, max-age=31536000, immutable', 'x-content-type-options': 'nosniff' } });
  }
  if (req.method !== 'PUT') return json({ error: 'method' }, 405);
  if (!(await signedIn(req, s))) return json({ error: 'auth' }, 401);
  const buf = Buffer.from(await req.arrayBuffer());
  if (!buf.length) { await s.delete(`cover-${id}`); return json({ cover: '' }); }
  if (buf.length > COVER_BYTES || buf[0] !== 0xFF || buf[1] !== 0xD8) return json({ error: 'bad-image' }, 400);   // a JPEG, as the page makes it
  await s.set(`cover-${id}`, buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.length));
  return json({ cover: Date.now().toString(36) });
}

// ---- profile pictures: one small JPEG per reader, kept apart from the library under a name nobody can guess.
const PIC_TRIES = { free: 8, wait: () => 900, window: 3600 * 1000 };   // eight new pictures an hour, then one every quarter of an hour
const picName = (v) => typeof v === 'string' && /^[a-z0-9]{8,24}$/.test(v);
/** Delete every stored picture of this reader except the one to keep. */
async function dropPics(s, id, keep) {
  try {
    const list = await s.list({ prefix: `avatar-${id}-` });
    for (const b of (list && list.blobs) || []) if (b.key !== `avatar-${id}-${keep}`) await s.delete(b.key);
  } catch (e) { console.error('picture clean-up failed:', e); }
}
async function avatar(req, url, s) {
  const id = Number(url.searchParams.get('id'));
  if (req.method === 'GET') {
    const v = url.searchParams.get('v');
    if (!Number.isInteger(id) || id < 1 || !picName(v)) return json({ error: 'bad' }, 400);
    const img = await s.get(`avatar-${id}-${v}`, { type: 'arrayBuffer' });
    if (!img || !img.byteLength) return new Response(null, { status: 204, headers: { 'cache-control': 'no-store' } });
    return new Response(img, { headers: { 'content-type': 'image/jpeg', 'cache-control': 'private, max-age=31536000, immutable', 'x-content-type-options': 'nosniff' } });
  }
  if (req.method !== 'PUT') return json({ error: 'method' }, 405);
  if (url.searchParams.has('id')) {   // the librarian takes a reader's picture away (the page then saves the library without it)
    if (!(await signedIn(req, s))) return json({ error: 'auth' }, 401);
    if (!Number.isInteger(id) || id < 1) return json({ error: 'bad' }, 400);
    await dropPics(s, id, '');
    return json({ ok: true });
  }
  const me = readerOf(req, withStart(await s.get('doc', { type: 'json' })).data, await secret(s));
  if (!me) return json({ error: 'auth' }, 401);
  const wait = await countTry(s, `pic-${me.id}`, PIC_TRIES, Date.now());
  if (wait) return json({ error: 'wait', wait }, 429);
  const buf = Buffer.from(await req.arrayBuffer());
  if (!buf.length || buf.length > AVATAR_BYTES || buf[0] !== 0xFF || buf[1] !== 0xD8 || buf[2] !== 0xFF) return json({ error: 'bad-image' }, 400);   // a JPEG, as the page makes it
  const v = randomBytes(8).toString('hex');
  await s.set(`avatar-${me.id}-${v}`, buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.length));
  return json({ v });
}
/** Which picture each reader has: for signed-in readers and the desk only, so the public library gives no way to a face. */
async function picsList(req, s) {
  if (req.method !== 'GET') return json({ error: 'method' }, 405);
  const d = withStart(await s.get('doc', { type: 'json' })).data;
  if (!readerOf(req, d, await secret(s)) && !(await signedIn(req, s))) return json({ error: 'auth' }, 401);
  const pics = {};
  d.people.forEach((p) => { if (picName(p.pic) && p.active !== false) pics[p.id] = p.pic; });
  return json({ rev: Number(d.picRev) || 0, pics }, 200, { 'cache-control': 'no-store' });
}

// ---- e-books (PDF). The files live in a PRIVATE Supabase Storage bucket, not in Netlify: a function may only take about 6 MB per request,
// and a PDF is often bigger. The librarian's browser sends the file straight to Supabase through a one-time upload link this function
// hands out; readers get a link that works for ten minutes, and only when they are signed in. The book remembers just book.ebook =
// { v, name, size, at }; the file's name in the bucket is made from the book's number and v, never from anything the page sends.
// Needs two settings in Netlify (Environment variables): SUPABASE_URL and SUPABASE_SERVICE_KEY (the secret key: it never reaches the page).
const EBOOK_BUCKET = 'ebooks';
const EBOOK_MB = 50;                                   // the free Supabase plan accepts up to 50 MB per file
const ebookCfg = () => { const base = env('SUPABASE_URL').trim().replace(/\/+$/, ''), key = env('SUPABASE_SERVICE_KEY').trim(); return base && key ? { url: `${base}/storage/v1`, key } : null; };
const ebookVer = (v) => typeof v === 'string' && /^[a-z0-9]{6,16}$/.test(v);
const ebookPath = (id, v) => `book-${id}-${v}.pdf`;
const ebookUrl = (cfg, link) => (/^https?:\/\//.test(link) ? link : `${cfg.url}${link.startsWith('/') ? '' : '/'}${link}`);
let ebookBucketReady = false;
async function sb(cfg, method, path, body) {
  let res;
  try { res = await fetch(`${cfg.url}${path}`, { method, headers: { apikey: cfg.key, authorization: `Bearer ${cfg.key}`, ...(body ? { 'content-type': 'application/json' } : {}) }, body: body ? JSON.stringify(body) : undefined }); }
  catch (err) { return { ok: false, status: 0, data: { message: String(err && err.message) } }; }   // the address does not answer: SUPABASE_URL is wrong
  let data = null; try { data = await res.json(); } catch (_) { /* some answers have no body */ }
  return { ok: res.ok, status: res.status, data };
}
/** Why storage said no, in one word the page can explain: the address, the key, or something else. Never the key itself. */
function sbWhy(r) {
  const text = JSON.stringify(r.data || '');
  if (r.status === 0 || r.status === 404 && !/bucket|object/i.test(text)) return 'url';
  if (r.status === 401 || r.status === 403 || /jws|jwt|unauthor|signature|api.?key|row-level security|permission/i.test(text)) return 'key';
  if (r.status === 402 || /paused|quota|exceed/i.test(text)) return 'paused';
  return 'other';
}
let sbLast = null;
/** Makes the bucket the first time: private, PDF only, 50 MB at most. A bucket that already exists is what we want, too. */
async function ebookBucket(cfg) {
  if (ebookBucketReady) return true;
  const r = await sb(cfg, 'POST', '/bucket', { id: EBOOK_BUCKET, name: EBOOK_BUCKET, public: false, file_size_limit: EBOOK_MB * 1024 * 1024, allowed_mime_types: ['application/pdf'] });
  if (r.ok || r.status === 409 || (r.status === 400 && /exist/i.test(JSON.stringify(r.data)))) return (ebookBucketReady = true);
  console.error('e-book bucket could not be made:', r.status, JSON.stringify(r.data)); sbLast = r;
  return false;
}
async function ebook(req, url, s) {
  const id = Number(url.searchParams.get('id'));
  if (!Number.isInteger(id) || id < 1) return json({ error: 'bad' }, 400);
  const cfg = ebookCfg();
  if (!cfg) return json({ error: 'no-storage' }, 503);
  if (req.method === 'GET') {   // a reader (or the desk) opens a book
    const doc = withStart(await s.get('doc', { type: 'json' }));
    if (!(await signedIn(req, s)) && !readerOf(req, doc.data, await secret(s))) return json({ error: 'auth' }, 401);
    const b = doc.data.books.find((x) => x.id === id);
    if (!b || !b.ebook || !ebookVer(b.ebook.v)) return json({ error: 'none' }, 404);
    const r = await sb(cfg, 'POST', `/object/sign/${EBOOK_BUCKET}/${ebookPath(id, b.ebook.v)}`, { expiresIn: 600 });
    const link = r.ok && r.data && (r.data.signedURL || r.data.signedUrl);
    if (!link) return r.status === 404 || r.status === 400 ? json({ error: 'gone' }, 404) : json({ error: 'storage' }, 502);
    return json({ url: ebookUrl(cfg, link) });
  }
  if (!(await signedIn(req, s))) return json({ error: 'auth' }, 401);
  if (req.method === 'POST') {   // the desk wants to upload: hand out a one-time link for a new file
    let body = null; try { body = await req.json(); } catch (_) { /* not JSON */ }
    const size = Number(body && body.size);
    if (!Number.isFinite(size) || size < 100 || size > EBOOK_MB * 1024 * 1024) return json({ error: 'size', max: EBOOK_MB }, 400);
    if (!(await ebookBucket(cfg))) return json({ error: 'storage', step: 'bucket', why: sbWhy(sbLast || { status: 0 }), code: (sbLast || {}).status || 0 }, 502);
    const v = Date.now().toString(36) + randomBytes(2).toString('hex');
    const r = await sb(cfg, 'POST', `/object/upload/sign/${EBOOK_BUCKET}/${ebookPath(id, v)}`, {});
    const link = r.ok && r.data && r.data.url;
    if (!link) { console.error('e-book upload link failed:', r.status, JSON.stringify(r.data)); return json({ error: 'storage', step: 'link', why: sbWhy(r), code: r.status }, 502); }
    const key = env('SUPABASE_PUBLISHABLE_KEY').trim();   // optional: a publishable key is meant to be public
    return json({ v, upload: ebookUrl(cfg, link), ...(key ? { key } : {}) });
  }
  if (req.method === 'DELETE') {   // an old or removed file
    const v = url.searchParams.get('v');
    if (!ebookVer(v)) return json({ error: 'bad' }, 400);
    const r = await sb(cfg, 'DELETE', `/object/${EBOOK_BUCKET}/${ebookPath(id, v)}`);
    return r.ok || r.status === 404 ? json({ ok: true }) : json({ error: 'storage' }, 502);
  }
  return json({ error: 'method' }, 405);
}


// ---- Online books: any signed-in reader may share a PDF with a title, an author and a few words about it. It waits for the librarian, who
// opens it, then makes it public or turns it down; only then do other readers see and read it. The file goes from the reader's browser straight
// to the private "ebooks" bucket (the same one as the library's own PDFs), under online-<v>.pdf; the library keeps the description in data.online.
const ONLINE_MAX = 2000;                               // books in the list
const ONLINE_PENDING = 5;                              // waiting at once, per reader
const ONLINE_DAY = 10;                                 // shared per reader per day
const ONLINE_GENRES = ['uzlit', 'world', 'kids', 'science', 'history', 'school', 'english', 'lang', 'religion', 'arts', 'society', 'self', 'other'];
const ONLINE_LANGS = ['uz', 'ru', 'en', 'other'];
const onlinePath = (v) => `online-${v}.pdf`;
const oneLine = (x, n) => String(x == null ? '' : x).replace(/[\u0000-\u001f\u007f]+/g, ' ').replace(/\s+/g, ' ').trim().slice(0, n);
/** The one shape an online book may have, whoever sent it: anything else is dropped. */
function onlineClean(o) {
  if (!o || typeof o !== 'object' || !/^o[a-z0-9-]{4,40}$/.test(String(o.id || '')) || !ebookVer(o.v)) return null;
  const title = oneLine(o.title, 140), author = oneLine(o.author, 90);
  if (!title) return null;   // only the title is needed; the author may be left out
  const year = Number(o.year), pages = Number(o.pages), size = Number(o.size), by = Number(o.by);
  return {
    id: o.id, v: o.v, title, author,
    genre: ONLINE_GENRES.includes(o.genre) ? o.genre : 'other',
    lang: ONLINE_LANGS.includes(o.lang) ? o.lang : 'uz',
    ...(Number.isInteger(year) && year > 0 && year <= 2100 ? { year } : {}),
    ...(Number.isInteger(pages) && pages > 0 && pages < 20000 ? { pages } : {}),
    size: Number.isFinite(size) && size > 0 ? Math.round(size) : 0,
    desc: String(o.desc == null ? '' : o.desc).replace(/[\u0000-\u0009\u000b-\u001f\u007f]+/g, ' ').replace(/\n{3,}/g, '\n\n').trim().slice(0, 600),
    ...(Number.isInteger(by) && by > 0 ? { by } : {}),
    at: typeof o.at === 'string' ? o.at.slice(0, 30) : new Date().toISOString(),
    status: ['pending', 'approved', 'rejected'].includes(o.status) ? o.status : 'pending',
    ...(o.note ? { note: oneLine(o.note, 200) } : {}),
    ...(typeof o.seenAt === 'string' ? { seenAt: o.seenAt.slice(0, 30) } : {}),
  };
}
const onlineAdd = (d, me, body, day, rev) => {
  if (!Array.isArray(d.online)) d.online = [];
  const mine = d.online.filter((o) => o.by === me.id);
  if (mine.filter((o) => o.status === 'pending').length >= ONLINE_PENDING) return { error: 'online-many' };
  if (mine.filter((o) => String(o.at).slice(0, 10) === day).length >= ONLINE_DAY) return { error: 'online-day' };
  if (d.online.length >= ONLINE_MAX) return { error: 'online-full' };
  if (body.rights !== true) return { error: 'bad' };
  const item = onlineClean({ ...body, id: `o${rev}-${randomBytes(3).toString('hex')}`, by: me.id, at: new Date().toISOString(), status: 'pending', note: '' });
  if (!item) return { error: 'bad' };
  if (d.online.some((o) => o.v === item.v)) return { error: 'bad' };
  d.online.unshift(item);
  logAdd(d, item.at, actName(d, me.id), 'online-add', item.title, item.author);
  return { entry: { op: 'online', personId: me.id, id: item.id, item }, hold: { online: item.id } };
};
const onlineDrop = (d, me, body) => {
  const o = (d.online || []).find((x) => x.id === body.id && x.by === me.id);
  if (!o) return { error: 'none' };
  if (o.status === 'approved') return { error: 'bad' };   // a public book is taken down by the librarian
  d.online = d.online.filter((x) => x !== o);
  return { entry: { op: 'online-drop', personId: me.id, id: o.id }, hold: { v: o.v } };
};
async function online(req, url, s) {
  const cfg = ebookCfg();
  if (!cfg) return json({ error: 'no-storage' }, 503);
  const op = url.searchParams.get('op') || '';
  const desk = await signedIn(req, s);
  if (req.method === 'GET') {   // open a book: the desk always, a reader a public one or their own
    const doc = withStart(await s.get('doc', { type: 'json' })), who = desk ? null : readerOf(req, doc.data, await secret(s));
    if (!desk && !who) return json({ error: 'auth' }, 401);
    if (op === 'mine') return json({ mine: who ? (doc.data.online || []).filter((o) => o.by === who.id) : [] }, 200, { 'cache-control': 'no-store' });
    const o = (doc.data.online || []).find((x) => x.id === url.searchParams.get('id'));
    if (!o || !(desk || o.status === 'approved' || o.by === who.id)) return json({ error: 'none' }, 404);
    const r = await sb(cfg, 'POST', `/object/sign/${EBOOK_BUCKET}/${onlinePath(o.v)}`, { expiresIn: 900 });
    const link = r.ok && r.data && (r.data.signedURL || r.data.signedUrl);
    if (!link) return r.status === 404 || r.status === 400 ? json({ error: 'gone' }, 404) : json({ error: 'storage' }, 502);
    return json({ url: ebookUrl(cfg, link) });
  }
  if (req.method === 'POST' && op === 'grant') {   // a one-time upload link, before the book is described
    if (!desk) {
      const doc = withStart(await s.get('doc', { type: 'json' })), who = readerOf(req, doc.data, await secret(s));
      if (!who) return json({ error: 'auth' }, 401);
      const mine = (doc.data.online || []).filter((o) => o.by === who.id);
      if (mine.filter((o) => o.status === 'pending').length >= ONLINE_PENDING) return json({ error: 'online-many' }, 409);
      if (mine.filter((o) => String(o.at).slice(0, 10) === today()).length >= ONLINE_DAY) return json({ error: 'online-day' }, 409);
      const wait = await countTry(s, `online-${who.id}`, { free: 30, wait: () => 600, window: 3600 * 1000 }, Date.now());
      if (wait) return json({ error: 'wait', wait }, 429);
    }
    let body = null; try { body = await req.json(); } catch (_) { /* not JSON */ }
    const size = Number(body && body.size);
    if (!Number.isFinite(size) || size < 100 || size > EBOOK_MB * 1024 * 1024) return json({ error: 'size', max: EBOOK_MB }, 400);
    if (!(await ebookBucket(cfg))) return json({ error: 'storage', step: 'bucket', why: sbWhy(sbLast || { status: 0 }), code: (sbLast || {}).status || 0 }, 502);
    const v = Date.now().toString(36) + randomBytes(2).toString('hex');
    const r = await sb(cfg, 'POST', `/object/upload/sign/${EBOOK_BUCKET}/${onlinePath(v)}`, {});
    const link = r.ok && r.data && r.data.url;
    if (!link) { console.error('online book upload link failed:', r.status, JSON.stringify(r.data)); return json({ error: 'storage', step: 'link', why: sbWhy(r), code: r.status }, 502); }
    const key = env('SUPABASE_PUBLISHABLE_KEY').trim();
    return json({ v, upload: ebookUrl(cfg, link), ...(key ? { key } : {}) });
  }
  if (req.method === 'POST' && op === 'add') {   // the file is up: the reader describes it and it waits for the librarian
    let body = null; try { body = await req.clone().json(); } catch (_) { /* not JSON */ }
    if (!body || !ebookVer(body.v)) return json({ error: 'bad' }, 400);
    const r = await sb(cfg, 'POST', `/object/sign/${EBOOK_BUCKET}/${onlinePath(body.v)}`, { expiresIn: 60 });   // the file must really be there
    if (!(r.ok && r.data && (r.data.signedURL || r.data.signedUrl))) return json({ error: 'online-nofile' }, 409);
    return await readerStep(req, url, s, onlineAdd);
  }
  if (req.method === 'POST' && op === 'drop') {   // the reader takes back a book that is still waiting (or was turned down)
    let body = null; try { body = await req.clone().json(); } catch (_) { /* not JSON */ }
    const doc = withStart(await s.get('doc', { type: 'json' })), who = readerOf(req, doc.data, await secret(s));
    const o = who && body && (doc.data.online || []).find((x) => x.id === body.id && x.by === who.id);
    const res = await readerStep(req, url, s, onlineDrop);
    if (res.status === 200 && o && ebookVer(o.v)) await sb(cfg, 'DELETE', `/object/${EBOOK_BUCKET}/${onlinePath(o.v)}`);
    return res;
  }
  if (req.method === 'DELETE') {   // the desk removes the file of a book it turned down or took off
    if (!desk) return json({ error: 'auth' }, 401);
    const v = url.searchParams.get('v');
    if (!ebookVer(v)) return json({ error: 'bad' }, 400);
    const r = await sb(cfg, 'DELETE', `/object/${EBOOK_BUCKET}/${onlinePath(v)}`);
    return r.ok || r.status === 404 ? json({ ok: true }) : json({ error: 'storage' }, 502);
  }
  return json({ error: 'method' }, 405);
}

// ---- Audiobooks. Same idea as the PDFs, in a second private bucket: every chapter is one audio file the librarian's browser sends straight
// to Supabase. The book remembers book.audio = { tracks: [{ v, title, size, dur }], at }; a file's name in the bucket is made from the
// book's number and v. A reader gets a link for one chapter that stays valid for four hours, so a long chapter keeps playing.
const AUDIO_BUCKET = 'audiobooks';
const AUDIO_MB = 50;                                   // per chapter, the free Supabase plan's limit; longer recordings are split into chapters
const AUDIO_TYPES = ['audio/mpeg', 'audio/mp3', 'audio/mp4', 'audio/x-m4a', 'audio/m4a', 'audio/aac', 'audio/ogg', 'audio/opus', 'audio/wav', 'audio/x-wav', 'audio/webm', 'audio/flac'];
const audioPath = (id, v) => `audio-${id}-${v}`;
let audioBucketReady = false;
async function audioBucket(cfg) {
  if (audioBucketReady) return true;
  const r = await sb(cfg, 'POST', '/bucket', { id: AUDIO_BUCKET, name: AUDIO_BUCKET, public: false, file_size_limit: AUDIO_MB * 1024 * 1024, allowed_mime_types: AUDIO_TYPES });
  if (r.ok || r.status === 409 || (r.status === 400 && /exist/i.test(JSON.stringify(r.data)))) return (audioBucketReady = true);
  console.error('audiobook bucket could not be made:', r.status, JSON.stringify(r.data)); sbLast = r;
  return false;
}
async function audio(req, url, s) {
  const id = Number(url.searchParams.get('id'));
  if (!Number.isInteger(id) || id < 1) return json({ error: 'bad' }, 400);
  const cfg = ebookCfg();
  if (!cfg) return json({ error: 'no-storage' }, 503);
  if (req.method === 'GET') {   // a reader (or the desk) plays one chapter
    const v = url.searchParams.get('v');
    if (!ebookVer(v)) return json({ error: 'bad' }, 400);
    const doc = withStart(await s.get('doc', { type: 'json' }));
    if (!(await signedIn(req, s)) && !readerOf(req, doc.data, await secret(s))) return json({ error: 'auth' }, 401);
    const b = doc.data.books.find((x) => x.id === id);
    if (!b || !b.audio || !Array.isArray(b.audio.tracks) || !b.audio.tracks.some((t) => t && t.v === v)) return json({ error: 'none' }, 404);
    const r = await sb(cfg, 'POST', `/object/sign/${AUDIO_BUCKET}/${audioPath(id, v)}`, { expiresIn: 14400 });
    const link = r.ok && r.data && (r.data.signedURL || r.data.signedUrl);
    if (!link) return r.status === 404 || r.status === 400 ? json({ error: 'gone' }, 404) : json({ error: 'storage' }, 502);
    return json({ url: ebookUrl(cfg, link) });
  }
  if (!(await signedIn(req, s))) return json({ error: 'auth' }, 401);
  if (req.method === 'POST') {   // the desk adds a chapter: hand out a one-time upload link
    let body = null; try { body = await req.json(); } catch (_) { /* not JSON */ }
    const size = Number(body && body.size);
    if (!Number.isFinite(size) || size < 1000 || size > AUDIO_MB * 1024 * 1024) return json({ error: 'size', max: AUDIO_MB }, 400);
    if (!(await audioBucket(cfg))) return json({ error: 'storage', step: 'bucket', why: sbWhy(sbLast || { status: 0 }), code: (sbLast || {}).status || 0 }, 502);
    const v = Date.now().toString(36) + randomBytes(2).toString('hex');
    const r = await sb(cfg, 'POST', `/object/upload/sign/${AUDIO_BUCKET}/${audioPath(id, v)}`, {});
    const link = r.ok && r.data && r.data.url;
    if (!link) { console.error('audiobook upload link failed:', r.status, JSON.stringify(r.data)); return json({ error: 'storage', step: 'link', why: sbWhy(r), code: r.status }, 502); }
    const key = env('SUPABASE_PUBLISHABLE_KEY').trim();
    return json({ v, upload: ebookUrl(cfg, link), ...(key ? { key } : {}) });
  }
  if (req.method === 'DELETE') {   // a removed chapter
    const v = url.searchParams.get('v');
    if (!ebookVer(v)) return json({ error: 'bad' }, 400);
    const r = await sb(cfg, 'DELETE', `/object/${AUDIO_BUCKET}/${audioPath(id, v)}`);
    return r.ok || r.status === 404 ? json({ ok: true }) : json({ error: 'storage' }, 502);
  }
  return json({ error: 'method' }, 405);
}

export default async (req, context) => {
  try {
    const url = new URL(req.url), s = store();
    const post = (run) => (req.method === 'POST' ? run() : json({ error: 'method' }, 405));
    if (url.pathname.endsWith('/reader/login')) return await post(() => readerLogin(req, context, s));
    if (url.pathname.endsWith('/ebook')) return await ebook(req, url, s);
    if (url.pathname.endsWith('/audio')) return await audio(req, url, s);
    if (url.pathname.endsWith('/online')) return await online(req, url, s);
    if (url.pathname.endsWith('/cover')) return await cover(req, url, s);
    if (url.pathname.endsWith('/avatar')) return await avatar(req, url, s);
    if (url.pathname.endsWith('/pics')) return await picsList(req, s);
    if (url.pathname.endsWith('/act')) return await post(() => readerStep(req, url, s, act));
    if (url.pathname.endsWith('/unreserve')) return await post(() => readerStep(req, url, s, unreserve));
    if (url.pathname.endsWith('/reserve')) return await post(() => readerStep(req, url, s, reserve));
    if (url.pathname.endsWith('/login')) return await post(() => login(req, context, s));
    if (req.method === 'GET') return await read(req, url, s);
    if (req.method === 'PUT') return await write(req, url, s);
    return json({ error: 'method' }, 405);
  } catch (e) {
    console.error('library function failed:', e);
    return json({ error: 'server' }, 500);
  }
};

export const config = { path: ['/api/library', '/api/library/login', '/api/library/reader/login', '/api/library/reserve', '/api/library/unreserve', '/api/library/act', '/api/library/cover', '/api/library/ebook', '/api/library/audio', '/api/library/online', '/api/library/avatar', '/api/library/pics'] };
