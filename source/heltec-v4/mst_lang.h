// The words on the screen in seven languages. Made by gen.py from texts.py; change the words there.
// tr("english text") gives the text in the language of the board, or the English one when there is no other.
// Letters: one byte each, so that the number of bytes is the number of columns. 0xA0 to 0xFF are Latin-1,
// 0x80 to 0x8F are the Polish letters ą ć ę ł ń ś ź ż Ą Ć Ę Ł Ń Ś Ź Ż
#pragma once
#include <stdint.h>
#include <string.h>

#define MST_LANGS 7
static const char* const MST_LANG_CODE[MST_LANGS] = {"en", "pt", "es", "fr", "de", "it", "pl"};
static uint8_t mstLang = 0;  // 0 = English
static uint8_t langOf(const char* code) {
  for (uint8_t i = 0; i < MST_LANGS; i++)
    if (!strcmp(code, MST_LANG_CODE[i])) return i;
  return 0;
}

static const char* const MST_TEXT[][MST_LANGS] = {
  {"starting...", "a arrancar...", "arrancando...", "d\351marrage...", "startet...", "avvio...", "uruchamianie..."},  // a arrancar... | arrancando... | démarrage... | startet... | avvio... | uruchamianie...
  {"waiting for spam...", "\340 espera de spam...", "esperando spam...", "attente de spam...", "warte auf Spam...", "attendo spam...", "czekam na spam..."},  // à espera de spam... | esperando spam... | attente de spam... | warte auf Spam... | attendo spam... | czekam na spam...
  {"DIRECT %s %lus", "%s DIRETO %lus", "%s DIRECTO %lus", "%s DIRECT %lus", "%s DIREKT %lus", "%s DIRETTO %lus", "%s BEZP. %lus"},  // %s DIRETO %lus | %s DIRECTO %lus | %s DIRECT %lus | %s DIREKT %lus | %s DIRETTO %lus | %s BEZP. %lus
  {"relayed h%u %lus", "via rep h%u %lus", "via rep h%u %lus", "via r\351p h%u %lus", "via Rep h%u %lus", "via rip h%u %lus", "przekaz h%u %lus"},  // via rep h%u %lus | via rep h%u %lus | via rép h%u %lus | via Rep h%u %lus | via rip h%u %lus | przekaz h%u %lus
  {"S%d best before %d", "S%d antes m\341x %d", "S%d antes m\341x %d", "S%d max avant %d", "S%d bisher max %d", "S%d prima max %d", "S%d dot\200d max %d"},  // S%d antes máx %d | S%d antes máx %d | S%d max avant %d | S%d bisher max %d | S%d prima max %d | S%d dotąd max %d
  {"S%d mid %d n%d/%d", "S%d med %d n%d/%d", "S%d med %d n%d/%d", "S%d m\351d %d n%d/%d", "S%d Med %d n%d/%d", "S%d med %d n%d/%d", "S%d med %d n%d/%d"},  // S%d med %d n%d/%d | S%d med %d n%d/%d | S%d méd %d n%d/%d | S%d Med %d n%d/%d | S%d med %d n%d/%d | S%d med %d n%d/%d
  {"direct: none yet S%d", "sem direto ainda S%d", "sin directo a\372n S%d", "pas de direct S%d", "nichts direkt S%d", "niente diretto S%d", "brak bezpo\205r. S%d"},  // sem direto ainda S%d | sin directo aún S%d | pas de direct S%d | nichts direkt S%d | niente diretto S%d | brak bezpośr. S%d
  {"direct: none yet  S%d", "sem direto ainda S%d", "sin directo a\372n S%d", "pas de direct S%d", "nichts direkt S%d", "niente diretto S%d", "brak bezpo\205r. S%d"},  // sem direto ainda S%d | sin directo aún S%d | pas de direct S%d | nichts direkt S%d | niente diretto S%d | brak bezpośr. S%d
  {"SIGNAL 2/8", "SINAL 2/8", "SE\321AL 2/8", "SIGNAL 2/8", "SIGNAL 2/8", "SEGNALE 2/8", "SYGNA\213 2/8"},  // SINAL 2/8 | SEÑAL 2/8 | SIGNAL 2/8 | SIGNAL 2/8 | SEGNALE 2/8 | SYGNAŁ 2/8
  {"COMPARE 3/8", "COMPARAR 3/8", "COMPARAR 3/8", "COMPARER 3/8", "VERGLEICH 3/8", "CONFRONTO 3/8", "POR\323WNAJ 3/8"},  // COMPARAR 3/8 | COMPARAR 3/8 | COMPARER 3/8 | VERGLEICH 3/8 | CONFRONTO 3/8 | PORÓWNAJ 3/8
  {"UP=AHEAD 4/8", "^=FRENTE 4/8", "^=DELANTE 4/8", "^=DEVANT 4/8", "OBEN=VORN 4/8", "^=AVANTI 4/8", "^=PRZ\323D 4/8"},  // ^=FRENTE 4/8 | ^=DELANTE 4/8 | ^=DEVANT 4/8 | OBEN=VORN 4/8 | ^=AVANTI 4/8 | ^=PRZÓD 4/8
  {"UP=NORTH 4/8", "^=NORTE 4/8", "^=NORTE 4/8", "^=NORD 4/8", "OBEN=NORD 4/8", "^=NORD 4/8", "^=P\323\213NOC 4/8"},  // ^=NORTE 4/8 | ^=NORTE 4/8 | ^=NORD 4/8 | OBEN=NORD 4/8 | ^=NORD 4/8 | ^=PÓŁNOC 4/8
  {"COMPASS 4/8  up=ahead", "B\332SSOLA 4/8 ^=frente", "BR\332JULA 4/8 ^=delante", "BOUSSOLE 4/8 ^=devant", "KOMPASS 4/8 oben=vorn", "BUSSOLA 4/8 ^=avanti", "KOMPAS 4/8 ^=prz\363d"},  // BÚSSOLA 4/8 ^=frente | BRÚJULA 4/8 ^=delante | BOUSSOLE 4/8 ^=devant | KOMPASS 4/8 oben=vorn | BUSSOLA 4/8 ^=avanti | KOMPAS 4/8 ^=przód
  {"COMPASS 4/8  up=North", "B\332SSOLA 4/8 ^=norte", "BR\332JULA 4/8 ^=norte", "BOUSSOLE 4/8 ^=nord", "KOMPASS 4/8 oben=Nord", "BUSSOLA 4/8 ^=nord", "KOMPAS 4/8 ^=p\363\203noc"},  // BÚSSOLA 4/8 ^=norte | BRÚJULA 4/8 ^=norte | BOUSSOLE 4/8 ^=nord | KOMPASS 4/8 oben=Nord | BUSSOLA 4/8 ^=nord | KOMPAS 4/8 ^=północ
  {"good", "bom", "bien", "bon", "gut", "bene", "dobr"},  // bom | bien | bon | gut | bene | dobr
  {"fair", "m\351d.", "reg.", "moy.", "ok", "ok", "\205red"},  // méd. | reg. | moy. | ok | ok | śred
  {"weak", "mau", "mal", "flou", "vage", "male", "s\203ab"},  // mau | mal | flou | vage | male | słab
  {"no GPS", "sem GPS", "sin GPS", "sans GPS", "kein GPS", "senza GPS", "brak GPS"},  // sem GPS | sin GPS | sans GPS | kein GPS | senza GPS | brak GPS
  {"no fix", "sem pos.", "sin pos.", "sans fix", "kein Fix", "no fix", "brak poz."},  // sem pos. | sin pos. | sans fix | kein Fix | no fix | brak poz.
  {"direct %d/6", "direto %d/6", "dir. %d/6", "direct %d/6", "direkt %d/6", "dir. %d/6", "bezp. %d/6"},  // direto %d/6 | dir. %d/6 | direct %d/6 | direkt %d/6 | dir. %d/6 | bezp. %d/6
  {"spread", "alargue", "ampl\355a", "\351largir", "weiter", "allarga", "poszerz"},  // alargue | amplía | élargir | weiter | allarga | poszerz
  {"out more", "a zona", "la zona", "la zone", "verteilen", "la zona", "obszar"},  // a zona | la zona | la zone | verteilen | la zona | obszar
  {"relayed", "retransm.", "retransm.", "relay\351", "Repeater", "ritrasm.", "przekaz."},  // retransm. | retransm. | relayé | Repeater | ritrasm. | przekaz.
  {"only:", "apenas:", "solo:", "seulement", "allein:", "soltanto", "tylko:"},  // apenas: | solo: | seulement | allein: | soltanto | tylko:
  {"no arrow", "sem seta", "0 flechas", "0 fl\350che", "0 Pfeile", "0 frecce", "bez strz."},  // sem seta | 0 flechas | 0 flèche | 0 Pfeile | 0 frecce | bez strz.
  {"keep on", "continue", "sigue", "continuez", "weiter", "continua", "dalej"},  // continue | sigue | continuez | weiter | continua | dalej
  {"best %d", "m\341x %d", "m\341x %d", "max %d", "max %d", "max %d", "max %d"},  // máx %d | máx %d | max %d | max %d | max %d | max %d
  {"best %ddBm", "m\341x %ddBm", "m\341x %ddBm", "max %ddBm", "max %ddBm", "max %ddBm", "max %ddBm"},  // máx %ddBm | máx %ddBm | max %ddBm | max %ddBm | max %ddBm | max %ddBm
  {"is here", "\351 aqui", "es aqu\355", "c'est ici", "ist hier", "\350 qui", "jest tu"},  // é aqui | es aquí | c'est ici | ist hier | è qui | jest tu
  {"aim bot", "alvo bot", "obj. bot", "vise bot", "Ziel bot", "mira bot", "cel bot"},  // alvo bot | obj. bot | vise bot | Ziel bot | mira bot | cel bot
  {"aim spam", "alvo spam", "obj. spam", "vise spam", "Ziel spam", "mira spam", "cel spam"},  // alvo spam | obj. spam | vise spam | Ziel spam | mira spam | cel spam
  {"aim %d", "alvo %d", "obj. %d", "vise %d", "Ziel %d", "mira %d", "cel %d"},  // alvo %d | obj. %d | vise %d | Ziel %d | mira %d | cel %d
  {"GUIDE 5/8", "GUIA 5/8", "GU\315A 5/8", "GUIDE 5/8", "LOTSE 5/8", "GUIDA 5/8", "TRASA 5/8"},  // GUIA 5/8 | GUÍA 5/8 | GUIDE 5/8 | LOTSE 5/8 | GUIDA 5/8 | TRASA 5/8
  {"GUIDE 5/8 T%d/%d", "GUIA 5/8 T%d/%d", "GU\315A 5/8 T%d/%d", "GUIDE 5/8 T%d/%d", "LOTSE 5/8 T%d/%d", "GUIDA 5/8 T%d/%d", "TRASA 5/8 T%d/%d"},  // GUIA 5/8 T%d/%d | GUÍA 5/8 T%d/%d | GUIDE 5/8 T%d/%d | LOTSE 5/8 T%d/%d | GUIDA 5/8 T%d/%d | TRASA 5/8 T%d/%d
  {"waiting for GPS fix", "\340 espera do GPS", "esperando al GPS", "attente du fix GPS", "warte auf GPS-Fix", "attendo il fix GPS", "czekam na GPS"},  // à espera do GPS | esperando al GPS | attente du fix GPS | warte auf GPS-Fix | attendo il fix GPS | czekam na GPS
  {"no data from the GPS", "sem dados do GPS", "sin datos del GPS", "pas de donn\351es GPS", "keine GPS-Daten", "nessun dato dal GPS", "brak danych z GPS"},  // sem dados do GPS | sin datos del GPS | pas de données GPS | keine GPS-Daten | nessun dato dal GPS | brak danych z GPS
  {"strongest spot:", "local mais forte:", "lugar m\341s fuerte:", "point le plus fort :", "st\344rkste Stelle:", "punto pi\371 forte:", "najmocniejszy pkt:"},  // local mais forte: | lugar más fuerte: | point le plus fort : | stärkste Stelle: | punto più forte: | najmocniejszy pkt:
  {"NO DIRECT SIGNAL YET", "AINDA SEM DIRETO", "A\332N SIN DIRECTO", "PAS ENCORE DE DIRECT", "NOCH NICHTS DIREKT", "NESSUN DIRETTO ORA", "BRAK BEZPO\215REDNIEGO"},  // AINDA SEM DIRETO | AÚN SIN DIRECTO | PAS ENCORE DE DIRECT | NOCH NICHTS DIREKT | NESSUN DIRETTO ORA | BRAK BEZPOŚREDNIEGO
  {"only relayed copies", "s\363 via repetidores", "solo por repetidor", "seulement relay\351", "nur \374ber Repeater", "solo via ripetitori", "tylko przekazane"},  // só via repetidores | solo por repetidor | seulement relayé | nur über Repeater | solo via ripetitori | tylko przekazane
  {"nothing heard yet", "nada ouvido ainda", "nada o\355do a\372n", "rien entendu encore", "noch nichts geh\366rt", "ancora niente", "jeszcze nic"},  // nada ouvido ainda | nada oído aún | rien entendu encore | noch nichts gehört | ancora niente | jeszcze nic
  {"here: keep moving", "aqui: continue", "aqu\355: sigue", "ici : continuez", "hier: weiter", "qui: continua", "tu: jed\206 dalej"},  // aqui: continue | aquí: sigue | ici : continuez | hier: weiter | qui: continua | tu: jedź dalej
  {"heard %d  direct 0", "ouvidas %d direto 0", "o\355das %d directo 0", "re\347us %d  direct 0", "geh\366rt %d direkt 0", "uditi %d diretti 0", "s\203ysz. %d bezp. 0"},  // ouvidas %d direto 0 | oídas %d directo 0 | reçus %d  direct 0 | gehört %d direkt 0 | uditi %d diretti 0 | słysz. %d bezp. 0
  {"AT THE POINT: wait", "NO PONTO: espere", "EN EL PUNTO: espera", "AU POINT : attendez", "AM PUNKT: warten", "SUL PUNTO: aspetta", "NA PUNKCIE: czekaj"},  // NO PONTO: espere | EN EL PUNTO: espera | AU POINT : attendez | AM PUNKT: warten | SUL PUNTO: aspetta | NA PUNKCIE: czekaj
  {"AT STRONGEST SPOT", "NO LOCAL MAIS FORTE", "EN EL M\301S FUERTE", "AU POINT LE + FORT", "AN ST\304RKSTER STELLE", "NEL PUNTO PI\331 FORTE", "NAJMOCNIEJSZY PUNKT"},  // NO LOCAL MAIS FORTE | EN EL MÁS FUERTE | AU POINT LE + FORT | AN STÄRKSTER STELLE | NEL PUNTO PIÙ FORTE | NAJMOCNIEJSZY PUNKT
  {"STRONGER: GO ON TO", "MAIS FORTE: SIGA", "M\301S FUERTE: SIGUE", "PLUS FORT: CONTINUEZ", "ST\304RKER: WEITER ZU", "PI\331 FORTE: AVANTI", "MOCNIEJ: JED\216 DALEJ"},  // MAIS FORTE: SIGA | MÁS FUERTE: SIGUE | PLUS FORT: CONTINUEZ | STÄRKER: WEITER ZU | PIÙ FORTE: AVANTI | MOCNIEJ: JEDŹ DALEJ
  {"GO TO NEXT POINT", "V\301 AO PONTO SEGUINTE", "VE AL PR\323XIMO PUNTO", "ALLEZ AU POINT SUIV.", "ZUM N\304CHSTEN PUNKT", "AL PROSSIMO PUNTO", "DO NAST\212PNEGO PUNKTU"},  // VÁ AO PONTO SEGUINTE | VE AL PRÓXIMO PUNTO | ALLEZ AU POINT SUIV. | ZUM NÄCHSTEN PUNKT | AL PROSSIMO PUNTO | DO NASTĘPNEGO PUNKTU
  {"WEAKER: GO BACK TO", "MAIS FRACO: VOLTE", "M\301S D\311BIL: VUELVE", "PLUS FAIBLE: RETOUR", "SCHW\304CHER: ZUR\334CK", "PI\331 DEBOLE: TORNA", "S\213ABIEJ: WRACAJ"},  // MAIS FRACO: VOLTE | MÁS DÉBIL: VUELVE | PLUS FAIBLE: RETOUR | SCHWÄCHER: ZURÜCK | PIÙ DEBOLE: TORNA | SŁABIEJ: WRACAJ
  {"GO TO STRONGEST", "V\301 AO MAIS FORTE", "VE AL M\301S FUERTE", "ALLEZ AU PLUS FORT", "ZUM ST\304RKSTEN PUNKT", "VAI AL PI\331 FORTE", "DO NAJMOCNIEJSZEGO"},  // VÁ AO MAIS FORTE | VE AL MÁS FUERTE | ALLEZ AU PLUS FORT | ZUM STÄRKSTEN PUNKT | VAI AL PIÙ FORTE | DO NAJMOCNIEJSZEGO
  {"GO BACK TO STRONGEST", "VOLTE AO MAIS FORTE", "VUELVE AL M\301S FUERTE", "RETOUR AU PLUS FORT", "ZUR\334CK ZUM ST\304RKSTEN", "TORNA AL PI\331 FORTE", "DO NAJMOCNIEJSZEGO"},  // VOLTE AO MAIS FORTE | VUELVE AL MÁS FUERTE | RETOUR AU PLUS FORT | ZURÜCK ZUM STÄRKSTEN | TORNA AL PIÙ FORTE | DO NAJMOCNIEJSZEGO
  {"HERE", "AQUI", "AQU\315", "ICI", "HIER", "QUI", "TU"},  // AQUI | AQUÍ | ICI | HIER | QUI | TU
  {"^=ahead", "^frente", "^frente", "^devant", "^=vorn", "^avanti", "^=prz\363d"},  // ^frente | ^frente | ^devant | ^=vorn | ^avanti | ^=przód
  {"^=north", "^=norte", "^=norte", "^=nord", "^=Nord", "^=nord", "^p\363\203noc"},  // ^=norte | ^=norte | ^=nord | ^=Nord | ^=nord | ^północ
  {"GPS data unreadable", "dados GPS ileg\355veis", "datos GPS ilegibles", "GPS illisible", "GPS-Daten unlesbar", "dati GPS illeggibili", "dane GPS nieczytelne"},  // dados GPS ilegíveis | datos GPS ilegibles | GPS illisible | GPS-Daten unlesbar | dati GPS illeggibili | dane GPS nieczytelne
  {"trying other speeds", "a tentar velocidades", "probando velocidades", "essai autre vitesse", "teste andere Raten", "provo altre velocit\340", "pr\363buj\202 inne pr\202dk."},  // a tentar velocidades | probando velocidades | essai autre vitesse | teste andere Raten | provo altre velocità | próbuję inne prędk.
  {"check the module is", "veja se o m\363dulo", "mira si el m\363dulo", "v\351rifiez que le", "pr\374fen, ob das Modul", "controlla che il", "sprawd\206, czy modu\203"},  // veja se o módulo | mira si el módulo | vérifiez que le | prüfen, ob das Modul | controlla che il | sprawdź, czy moduł
  {"plugged in", "est\341 ligado", "est\341 conectado", "module est branch\351", "eingesteckt ist", "modulo sia collegato", "jest pod\203\200czony"},  // está ligado | está conectado | module est branché | eingesteckt ist | modulo sia collegato | jest podłączony
  {"no fix yet, %d sats", "sem posi\347\343o, %d sat", "sin posici\363n, %d sat", "pas de fix, %d sat", "kein Fix, %d Sat", "nessun fix, %d sat", "brak pozycji, %d sat"},  // sem posição, %d sat | sin posición, %d sat | pas de fix, %d sat | kein Fix, %d Sat | nessun fix, %d sat | brak pozycji, %d sat
  {"%d km/h to %d %s", "%d km/h p/ %d %s", "%d km/h a %d %s", "%d km/h vers %d %s", "%d km/h nach %d %s", "%d km/h a %d %s", "%d km/h na %d %s"},  // %d km/h p/ %d %s | %d km/h a %d %s | %d km/h vers %d %s | %d km/h nach %d %s | %d km/h a %d %s | %d km/h na %d %s
  {"%d km/h (standing)", "%d km/h (parado)", "%d km/h (parado)", "%d km/h (arr\352t)", "%d km/h (steht)", "%d km/h (fermo)", "%d km/h (post\363j)"},  // %d km/h (parado) | %d km/h (parado) | %d km/h (arrêt) | %d km/h (steht) | %d km/h (fermo) | %d km/h (postój)
  {"go outside, wait", "v\341 \340 rua e espere", "sal fuera y espera", "sortez et attendez", "nach drau\337en, warten", "esci e aspetta", "wyjd\206 i czekaj"},  // vá à rua e espere | sal fuera y espera | sortez et attendez | nach draußen, warten | esci e aspetta | wyjdź i czekaj
  {"readings %d  pin %c", "leituras %d  pin %c", "lecturas %d  pin %c", "mesures %d  pin %c", "Messungen %d  pin %c", "letture %d  pin %c", "odczyty %d  pin %c"},  // leituras %d  pin %c | lecturas %d  pin %c | mesures %d  pin %c | Messungen %d  pin %c | letture %d  pin %c | odczyty %d  pin %c
  {"S%d new one at %dm", "S%d nova aos %dm", "S%d nueva a %dm", "S%d suivant \340 %dm", "S%d neuer ab %dm", "S%d nuova a %dm", "S%d nowy od %dm"},  // S%d nova aos %dm | S%d nueva a %dm | S%d suivant à %dm | S%d neuer ab %dm | S%d nuova a %dm | S%d nowy od %dm
  {"REPEATERS 7/8", "REPETID. 7/8", "REPETID. 7/8", "R\311P\311TEURS 7/8", "REPEATER 7/8", "RIPETIT. 7/8", "PRZEMIEN. 7/8"},  // REPETID. 7/8 | REPETID. 7/8 | RÉPÉTEURS 7/8 | REPEATER 7/8 | RIPETIT. 7/8 | PRZEMIEN. 7/8
  {"TOP REPEATERS 7/8", "REPETIDORES 7/8", "REPETIDORES 7/8", "R\311P\311TEURS 7/8", "TOP-REPEATER 7/8", "RIPETITORI 7/8", "PRZEMIENNIKI 7/8"},  // REPETIDORES 7/8 | REPETIDORES 7/8 | RÉPÉTEURS 7/8 | TOP-REPEATER 7/8 | RIPETITORI 7/8 | PRZEMIENNIKI 7/8
  {"last", "\372lt.", "\372lt.", "dern", "letzt", "ult.", "ost."},  // últ. | últ. | dern | letzt | ult. | ost.
  {"no spam heard yet", "ainda sem spam", "a\372n sin spam", "pas encore de spam", "noch kein Spam", "ancora niente spam", "jeszcze bez spamu"},  // ainda sem spam | aún sin spam | pas encore de spam | noch kein Spam | ancora niente spam | jeszcze bez spamu
  {"SPAM %lu  copies %lu", "SPAM %lu  c\363pias %lu", "SPAM %lu  copias %lu", "SPAM %lu  copies %lu", "SPAM %lu  Kopien %lu", "SPAM %lu  copie %lu", "SPAM %lu  kopie %lu"},  // SPAM %lu  cópias %lu | SPAM %lu  copias %lu | SPAM %lu  copies %lu | SPAM %lu  Kopien %lu | SPAM %lu  copie %lu | SPAM %lu  kopie %lu
  {"SPAM %lu cop. %lu", "SPAM %lu c\363p. %lu", "SPAM %lu cop. %lu", "SPAM %lu cop. %lu", "SPAM %lu Kop. %lu", "SPAM %lu cop. %lu", "SPAM %lu kop. %lu"},  // SPAM %lu cóp. %lu | SPAM %lu cop. %lu | SPAM %lu cop. %lu | SPAM %lu Kop. %lu | SPAM %lu cop. %lu | SPAM %lu kop. %lu
  {"SPAM %lu  (copies %lu)", "SPAM %lu (c\363pias %lu)", "SPAM %lu (copias %lu)", "SPAM %lu (copies %lu)", "SPAM %lu (Kopien %lu)", "SPAM %lu (copie %lu)", "SPAM %lu (kopie %lu)"},  // SPAM %lu (cópias %lu) | SPAM %lu (copias %lu) | SPAM %lu (copies %lu) | SPAM %lu (Kopien %lu) | SPAM %lu (copie %lu) | SPAM %lu (kopie %lu)
  {"wait", "espere", "espera", "attente", "warten", "aspetta", "czekaj"},  // espere | espera | attente | warten | aspetta | czekaj
  {"DIR %lu/%lu mid %d", "DIR %lu/%lu med %d", "DIR %lu/%lu med %d", "DIR %lu/%lu m\351d %d", "DIR %lu/%lu Med %d", "DIR %lu/%lu med %d", "BEZP %lu/%lu med %d"},  // DIR %lu/%lu med %d | DIR %lu/%lu med %d | DIR %lu/%lu méd %d | DIR %lu/%lu Med %d | DIR %lu/%lu med %d | BEZP %lu/%lu med %d
  {"dir %lu/%lu %s %d", "dir %lu/%lu %s %d", "dir %lu/%lu %s %d", "dir %lu/%lu %s %d", "dir %lu/%lu %s %d", "dir %lu/%lu %s %d", "bezp %lu/%lu %s %d"},  // dir %lu/%lu %s %d | dir %lu/%lu %s %d | dir %lu/%lu %s %d | dir %lu/%lu %s %d | dir %lu/%lu %s %d | bezp %lu/%lu %s %d
  {"dir 0/%lu %s", "dir 0/%lu %s", "dir 0/%lu %s", "dir 0/%lu %s", "dir 0/%lu %s", "dir 0/%lu %s", "bezp 0/%lu %s"},  // dir 0/%lu %s | dir 0/%lu %s | dir 0/%lu %s | dir 0/%lu %s | dir 0/%lu %s | bezp 0/%lu %s
  {"BOT %d %ddBm %lum ago", "BOT %d %ddBm %lu min", "BOT %d %ddBm %lu min", "BOT %d %ddBm %lu min", "BOT %d %ddBm %lu min", "BOT %d %ddBm %lu min", "BOT %d %ddBm %lu min"},  // BOT %d %ddBm %lu min | BOT %d %ddBm %lu min | BOT %d %ddBm %lu min | BOT %d %ddBm %lu min | BOT %d %ddBm %lu min | BOT %d %ddBm %lu min
  {"hold 1s = track it", "1s premido = seguir", "mant\351n 1s = seguir", "appui 1s = suivre", "1s halten = folgen", "tieni 1s = segui", "trzymaj 1s = \205led\206"},  // 1s premido = seguir | mantén 1s = seguir | appui 1s = suivre | 1s halten = folgen | tieni 1s = segui | trzymaj 1s = śledź
  {"PAIRING CODE", "C\323DIGO BT", "C\323DIGO BT", "CODE BLUETOOTH", "BLUETOOTH-CODE", "CODICE BT", "KOD BLUETOOTH"},  // CÓDIGO BT | CÓDIGO BT | CODE BLUETOOTH | BLUETOOTH-CODE | CODICE BT | KOD BLUETOOTH
  {"Type it on the phone", "Escreva-o no", "Escr\355belo en el", "\300 taper sur le", "Am Telefon oder", "Scrivilo sul", "Wpisz go w telefonie"},  // Escreva-o no | Escríbelo en el | À taper sur le | Am Telefon oder | Scrivilo sul | Wpisz go w telefonie
  {"or computer.", "telem\363vel ou no PC.", "m\363vil o en el PC.", "t\351l\351phone ou le PC.", "PC eingeben.", "telefono o sul PC.", "lub komputerze."},  // telemóvel ou no PC. | móvil o en el PC. | téléphone ou le PC. | PC eingeben. | telefono o sul PC. | lub komputerze.
  {"BLUETOOTH PAIRING", "EMPARELHAR BLUETOOTH", "EMPAREJAR BLUETOOTH", "APPAIRAGE BLUETOOTH", "BLUETOOTH KOPPELN", "ASSOCIA BLUETOOTH", "PAROWANIE BLUETOOTH"},  // EMPARELHAR BLUETOOTH | EMPAREJAR BLUETOOTH | APPAIRAGE BLUETOOTH | BLUETOOTH KOPPELN | ASSOCIA BLUETOOTH | PAROWANIE BLUETOOTH
  {"type it on the phone", "escreva no telem\363vel", "escr\355belo en el m\363vil", "\340 taper sur le t\351l.", "am Telefon eingeben", "scrivilo sul telefono", "wpisz go w telefonie"},  // escreva no telemóvel | escríbelo en el móvil | à taper sur le tél. | am Telefon eingeben | scrivilo sul telefono | wpisz go w telefonie
  {"SETUP NEEDED", "CONFIGURAR", "CONFIGURAR", "\300 CONFIGURER", "EINRICHTEN", "DA CONFIGURARE", "SKONFIGURUJ"},  // CONFIGURAR | CONFIGURAR | À CONFIGURER | EINRICHTEN | DA CONFIGURARE | SKONFIGURUJ
  {"Plug the USB cable", "Ligue o cabo USB", "Conecta el cable USB", "Branchez l'USB \340 un", "USB-Kabel an einen", "Collega il cavo USB", "Pod\203\200cz kabel USB do"},  // Ligue o cabo USB | Conecta el cable USB | Branchez l'USB à un | USB-Kabel an einen | Collega il cavo USB | Podłącz kabel USB do
  {"into a computer and", "a um computador e", "a un ordenador y", "ordinateur et ouvrez", "Computer stecken und", "a un computer e apri", "komputera i otw\363rz"},  // a um computador e | a un ordenador y | ordinateur et ouvrez | Computer stecken und | a un computer e apri | komputera i otwórz
  {"open the setup page", "abra a p\341gina no", "abre la p\341gina en", "la page dans Chrome", "die Seite in Chrome", "la pagina in Chrome", "stron\202 w Chrome"},  // abra a página no | abre la página en | la page dans Chrome | die Seite in Chrome | la pagina in Chrome | stronę w Chrome
  {"in Chrome or Edge.", "Chrome ou no Edge.", "Chrome o Edge.", "ou Edge.", "oder Edge \366ffnen.", "o Edge.", "lub Edge."},  // Chrome ou no Edge. | Chrome o Edge. | ou Edge. | oder Edge öffnen. | o Edge. | lub Edge.
  {"silent", "mudo", "mudo", "muet", "stumm", "muto", "milczy"},  // mudo | mudo | muet | stumm | muto | milczy
  {"RADIO FAILED", "FALHA NO R\301DIO", "FALLO DE RADIO", "\311CHEC RADIO", "FUNKFEHLER", "ERRORE RADIO", "B\213\210D RADIA"},  // FALHA NO RÁDIO | FALLO DE RADIO | ÉCHEC RADIO | FUNKFEHLER | ERRORE RADIO | BŁĄD RADIA
  {"RADIO INIT FAILED", "FALHA NO R\301DIO", "FALLO DE RADIO", "\311CHEC RADIO", "FUNKFEHLER", "ERRORE RADIO", "B\213\210D RADIA"},  // FALHA NO RÁDIO | FALLO DE RADIO | ÉCHEC RADIO | FUNKFEHLER | ERRORE RADIO | BŁĄD RADIA
  {"error %d", "erro %d", "error %d", "erreur %d", "Fehler %d", "errore %d", "b\203\200d %d"},  // erro %d | error %d | erreur %d | Fehler %d | errore %d | błąd %d
  {"check the settings", "veja as defini\347\365es", "revisa los ajustes", "v\351rifiez r\351glages", "pr\374fe Einstellungen", "controlla i valori", "sprawd\206 ustawienia"},  // veja as definições | revisa los ajustes | vérifiez réglages | prüfe Einstellungen | controlla i valori | sprawdź ustawienia
  {"check radio settings", "veja as defini\347\365es", "revisa los ajustes", "v\351rifiez r\351glages", "pr\374fe Einstellungen", "controlla i valori", "sprawd\206 ustawienia"},  // veja as definições | revisa los ajustes | vérifiez réglages | prüfe Einstellungen | controlla i valori | sprawdź ustawienia
  {"Bluetooth failed to", "O Bluetooth n\343o", "El Bluetooth no", "Le Bluetooth n'a", "Bluetooth startet", "Il Bluetooth non", "Bluetooth nie"},  // O Bluetooth não | El Bluetooth no | Le Bluetooth n'a | Bluetooth startet | Il Bluetooth non | Bluetooth nie
  {"start on this board", "arrancou na placa", "arranc\363 en la placa", "pas d\351marr\351", "auf dem Board nicht", "\350 partito", "uruchomi\203 si\202"},  // arrancou na placa | arrancó en la placa | pas démarré | auf dem Board nicht | è partito | uruchomił się
  {"off", "desligado", "apagado", "d\351sactiv\351", "aus", "spento", "wy\203\200czony"},  // desligado | apagado | désactivé | aus | spento | wyłączony
  {"Hold the button 1 s", "Prima o bot\343o 1 s", "Mant\351n el bot\363n 1 s", "Appuyez 1 s sur le", "Taste 1 s halten", "Tieni il tasto 1 s", "Przytrzymaj 1 s,"},  // Prima o botão 1 s | Mantén el botón 1 s | Appuyez 1 s sur le | Taste 1 s halten | Tieni il tasto 1 s | Przytrzymaj 1 s,
  {"to switch it on.", "para o ligar.", "para encenderlo.", "bouton pour activer.", "zum Einschalten.", "per accenderlo.", "aby w\203\200czy\201."},  // para o ligar. | para encenderlo. | bouton pour activer. | zum Einschalten. | per accenderlo. | aby włączyć.
  {"phone connected", "telem\363vel ligado", "m\363vil conectado", "t\351l\351phone connect\351", "Telefon verbunden", "telefono connesso", "telefon po\203\200czony"},  // telemóvel ligado | móvil conectado | téléphone connecté | Telefon verbunden | telefono connesso | telefon połączony
  {"phone needs a code", "falta o c\363digo", "falta el c\363digo", "il faut un code", "Code fehlt noch", "serve il codice", "potrzebny kod"},  // falta o código | falta el código | il faut un code | Code fehlt noch | serve il codice | potrzebny kod
  {"waiting for phone", "\340 espera do telem.", "esperando al m\363vil", "attente du t\351l\351phone", "warte auf Telefon", "attendo il telefono", "czekam na telefon"},  // à espera do telem. | esperando al móvil | attente du téléphone | warte auf Telefon | attendo il telefono | czekam na telefon
  {"name %s", "nome %s", "nombre %s", "nom %s", "Name %s", "nome %s", "nazwa %s"},  // nome %s | nombre %s | nom %s | Name %s | nome %s | nazwa %s
  {"Open the setup page", "Abra a p\341gina no", "Abre la p\341gina en", "Ouvrez la page dans", "Seite in Chrome auf", "Apri la pagina in", "Otw\363rz stron\202 w"},  // Abra a página no | Abre la página en | Ouvrez la page dans | Seite in Chrome auf | Apri la pagina in | Otwórz stronę w
  {"in Chrome on Android", "Chrome do Android", "Chrome de Android", "Chrome sur Android", "Android \366ffnen", "Chrome su Android", "Chrome na Androidzie"},  // Chrome do Android | Chrome de Android | Chrome sur Android | Android öffnen | Chrome su Android | Chrome na Androidzie
  {"always on (setting)", "sempre ligado", "siempre encendido", "toujours activ\351", "immer an", "sempre acceso", "zawsze w\203\200czony"},  // sempre ligado | siempre encendido | toujours activé | immer an | sempre acceso | zawsze włączony
  {"off in %lu min", "desliga em %lu min", "se apaga en %lu min", "arr\352t dans %lu min", "aus in %lu min", "si spegne in %lu min", "wy\203\200czy za %lu min"},  // desliga em %lu min | se apaga en %lu min | arrêt dans %lu min | aus in %lu min | si spegne in %lu min | wyłączy za %lu min
  {"1s off, 8s forget", "1s off, 8s esquecer", "1s off, 8s olvidar", "1s off, 8s oublier", "1s aus, 8s l\366schen", "1s off, 8s dimentica", "1s wy\203., 8s zapomnij"},  // 1s off, 8s esquecer | 1s off, 8s olvidar | 1s off, 8s oublier | 1s aus, 8s löschen | 1s off, 8s dimentica | 1s wył., 8s zapomnij
  {"did not start.", "n\343o arrancou.", "no arranc\363.", "n'a pas d\351marr\351.", "nicht gestartet.", "non \350 partito.", "nie uruchomi\203 si\202."},  // não arrancou. | no arrancó. | n'a pas démarré. | nicht gestartet. | non è partito. | nie uruchomił się.
  {"Wi-Fi still works.", "O Wi-Fi funciona.", "El Wi-Fi funciona.", "Le Wi-Fi marche.", "WLAN geht weiter.", "Il Wi-Fi funziona.", "Wi-Fi dzia\203a nadal."},  // O Wi-Fi funciona. | El Wi-Fi funciona. | Le Wi-Fi marche. | WLAN geht weiter. | Il Wi-Fi funziona. | Wi-Fi działa nadal.
  {"page %s, in Chrome", "p\341gina %s, no Chrome", "p\341gina %s, en Chrome", "page %s, dans Chrome", "Seite %s, in Chrome", "pagina %s, in Chrome", "strona %s, w Chrome"},  // página %s, no Chrome | página %s, en Chrome | page %s, dans Chrome | Seite %s, in Chrome | pagina %s, in Chrome | strona %s, w Chrome
  {"BLUETOOTH: OLD KEY", "CHAVE BT ANTIGA", "CLAVE BT ANTIGUA", "ANCIENNE CL\311 BT", "ALTER BT-SCHL\334SSEL", "VECCHIA CHIAVE BT", "STARY KLUCZ BT"},  // CHAVE BT ANTIGA | CLAVE BT ANTIGUA | ANCIENNE CLÉ BT | ALTER BT-SCHLÜSSEL | VECCHIA CHIAVE BT | STARY KLUCZ BT
  {"Remove this board in", "Remova esta placa nas", "Quita esta placa en", "Retirez cette carte", "Dieses Board in den", "Rimuovi la scheda", "Usu\204 t\202 p\203ytk\202 w"},  // Remova esta placa nas | Quita esta placa en | Retirez cette carte | Dieses Board in den | Rimuovi la scheda | Usuń tę płytkę w
  {"the phone's Bluetooth", "defini\347\365es Bluetooth", "los ajustes Bluetooth", "des r\351glages BT du", "BT-Einstellungen des", "dalle impostazioni BT", "ustawieniach BT"},  // definições Bluetooth | los ajustes Bluetooth | des réglages BT du | BT-Einstellungen des | dalle impostazioni BT | ustawieniach BT
  {"settings. Then", "do telem\363vel. Depois", "del m\363vil. Despu\351s", "t\351l\351phone. Ensuite,", "Telefons entfernen,", "del telefono. Poi", "telefonu. Potem"},  // do telemóvel. Depois | del móvil. Después | téléphone. Ensuite, | Telefons entfernen, | del telefono. Poi | telefonu. Potem
  {"connect again.", "ligue outra vez.", "conecta otra vez.", "reconnectez-vous.", "dann neu verbinden.", "ricollegati.", "po\203\200cz ponownie."},  // ligue outra vez. | conecta otra vez. | reconnectez-vous. | dann neu verbinden. | ricollegati. | połącz ponownie.
  {"%d S%d no time%s", "%d S%d --:--%s", "%d S%d --:--%s", "%d S%d --:--%s", "%d S%d --:--%s", "%d S%d --:--%s", "%d S%d --:--%s"},  // %d S%d --:--%s | %d S%d --:--%s | %d S%d --:--%s | %d S%d --:--%s | %d S%d --:--%s | %d S%d --:--%s
  {"no GPS fix", "sem posi\347\343o", "sin posici\363n", "pas de fix", "kein GPS-Fix", "nessun fix", "brak pozycji"},  // sem posição | sin posición | pas de fix | kein GPS-Fix | nessun fix | brak pozycji
  {"no GPS data", "sem dados", "sin datos", "GPS muet", "keine Daten", "nessun dato", "brak danych"},  // sem dados | sin datos | GPS muet | keine Daten | nessun dato | brak danych
  {"needs open", "quer c\351u", "sal al aire", "il faut un", "freier", "serve cielo", "potrzebne"},  // quer céu | sal al aire | il faut un | freier | serve cielo | potrzebne
  {"sky, or use", "aberto, ou", "libre, o usa", "ciel d\351gag\351", "Himmel n\366tig", "aperto, o la", "czyste niebo"},  // aberto, ou | libre, o usa | ciel dégagé | Himmel nötig | aperto, o la | czyste niebo
  {"phone page", "a p\341gina", "la p\341gina", "ou la page", "oder Seite", "pagina", "lub strona"},  // a página | la página | ou la page | oder Seite | pagina | lub strona
  {"phone silent", "telem. mudo", "m\363vil mudo", "t\351l. muet", "Tel. stumm", "tel. muto", "tel. milczy"},  // telem. mudo | móvil mudo | tél. muet | Tel. stumm | tel. muto | tel. milczy
  {"open page,", "abra p\341gina,", "abre p\341gina,", "ouvrez page,", "Seite auf,", "apri pagina,", "otw\363rz str.,"},  // abra página, | abre página, | ouvrez page, | Seite auf, | apri pagina, | otwórz str.,
  {"GPS on, keep", "GPS ligado,", "GPS activo,", "GPS activ\351,", "GPS an,", "GPS attivo,", "w\203\200cz GPS"},  // GPS ligado, | GPS activo, | GPS activé, | GPS an, | GPS attivo, | włącz GPS
  {"screen on", "ecr\343 ligado", "pant. activa", "\351cran allum\351", "Display an", "schermo on", "i ekran"},  // ecrã ligado | pant. activa | écran allumé | Display an | schermo on | i ekran
  {"spread out", "alargue zona", "ampl\355a zona", "\351largir zone", "verteilen", "allarga zona", "szerzej"},  // alargue zona | amplía zona | élargir zone | verteilen | allarga zona | szerzej
  {"relayed only", "s\363 via rep.", "solo por rep", "que via r\351p.", "nur via Rep.", "solo via rip", "tylko przek."},  // só via rep. | solo por rep | que via rép. | nur via Rep. | solo via rip | tylko przek.
  {"keep moving", "continue", "sigue", "continuez", "weiter", "continua", "jed\206 dalej"},  // continue | sigue | continuez | weiter | continua | jedź dalej
  {"no GPS fix: needs", "sem posi\347\343o: procure", "sin posici\363n: busca", "pas de fix : il faut", "kein Fix: freier", "nessun fix: serve", "brak poz.: potrzebne"},  // sem posição: procure | sin posición: busca | pas de fix : il faut | kein Fix: freier | nessun fix: serve | brak poz.: potrzebne
  {"no GPS data: needs", "sem dados: procure", "sin datos: busca", "GPS muet : il faut", "keine Daten: freier", "nessun dato: serve", "brak GPS: potrzebne"},  // sem dados: procure | sin datos: busca | GPS muet : il faut | keine Daten: freier | nessun dato: serve | brak GPS: potrzebne
  {"open sky, or use the", "c\351u aberto, ou use a", "cielo abierto o usa", "un ciel d\351gag\351, ou la", "Himmel n\366tig, oder", "cielo aperto, o la", "czyste niebo lub"},  // céu aberto, ou use a | cielo abierto o usa | un ciel dégagé, ou la | Himmel nötig, oder | cielo aperto, o la | czyste niebo lub
  {"phone page ", "p\341gina no telem\363vel", "la p\341gina del m\363vil", "page du t\351l\351phone", "Seite am Telefon", "pagina sul telefono", "strona w telefonie"},  // página no telemóvel | la página del móvil | page du téléphone | Seite am Telefon | pagina sul telefono | strona w telefonie
  {"phone silent: open", "telem. mudo: abra a", "m\363vil mudo: abre la", "t\351l. muet : ouvrez la", "Telefon stumm: Seite", "tel. muto: apri la", "telefon milczy:"},  // telem. mudo: abra a | móvil mudo: abre la | tél. muet : ouvrez la | Telefon stumm: Seite | tel. muto: apri la | telefon milczy:
  {"the page, GPS on,", "p\341gina, ligue o GPS e", "p\341gina, activa GPS y", "page, activez GPS et", "\366ffnen, GPS an,", "pagina, attiva GPS,", "otw\363rz stron\202, w\203\200cz"},  // página, ligue o GPS e | página, activa GPS y | page, activez GPS et | öffnen, GPS an, | pagina, attiva GPS, | otwórz stronę, włącz
  {"keep its screen on", "deixe o ecr\343 ligado", "deja la pantalla on", "gardez l'\351cran allum\351", "Display an lassen", "tieni acceso schermo", "GPS i ekran"},  // deixe o ecrã ligado | deja la pantalla on | gardez l'écran allumé | Display an lassen | tieni acceso schermo | GPS i ekran
  {"direct %d", "direto %d", "directo %d", "direct %d", "direkt %d", "diretti %d", "bezpo\205r. %d"},  // direto %d | directo %d | direct %d | direkt %d | diretti %d | bezpośr. %d
  {"GNSS: no fix, %d sats", "GNSS sem pos., %d sat", "GNSS sin pos., %d sat", "GNSS sans fix, %d sat", "GNSS kein Fix, %d Sat", "GNSS no fix, %d sat", "GNSS brak poz. %d sat"},  // GNSS sem pos., %d sat | GNSS sin pos., %d sat | GNSS sans fix, %d sat | GNSS kein Fix, %d Sat | GNSS no fix, %d sat | GNSS brak poz. %d sat
  {"Needs open sky. The", "Precisa de c\351u aberto", "Necesita cielo", "Il faut un ciel", "Freier Himmel n\366tig", "Serve cielo aperto", "Potrzebne czyste"},  // Precisa de céu aberto | Necesita cielo | Il faut un ciel | Freier Himmel nötig | Serve cielo aperto | Potrzebne czyste
  {"phone page can give", "ou da p\341gina do tel.", "abierto o la p\341gina", "d\351gag\351, ou la page", "oder Telefonseite", "o la pagina sul tel.", "niebo lub strona tel."},  // ou da página do tel. | abierto o la página | dégagé, ou la page | oder Telefonseite | o la pagina sul tel. | niebo lub strona tel.
  {"GNSS: searching module", "GNSS: procura m\363dulo", "GNSS: busco m\363dulo", "GNSS : recherche", "GNSS: suche Modul", "GNSS: cerco modulo", "GNSS: szukam modu\203u"},  // GNSS: procura módulo | GNSS: busco módulo | GNSS : recherche | GNSS: suche Modul | GNSS: cerco modulo | GNSS: szukam modułu
  {"GPS 6/8  no module", "GPS 6/8  sem m\363dulo", "GPS 6/8  sin m\363dulo", "GPS 6/8  sans module", "GPS 6/8  kein Modul", "GPS 6/8  no modulo", "GPS 6/8  brak modu\203u"},  // GPS 6/8  sem módulo | GPS 6/8  sin módulo | GPS 6/8  sans module | GPS 6/8  kein Modul | GPS 6/8  no modulo | GPS 6/8  brak modułu
  {"no phone data", "sem dados do telem.", "sin datos del m\363vil", "rien du t\351l\351phone", "keine Telefondaten", "niente dal telefono", "brak danych z tel."},  // sem dados do telem. | sin datos del móvil | rien du téléphone | keine Telefondaten | niente dal telefono | brak danych z tel.
  {"Open the page in", "Abra a p\341gina no", "Abre la p\341gina en", "Ouvrez la page dans", "Seite in Chrome", "Apri la pagina in", "Otw\363rz stron\202 w"},  // Abra a página no | Abre la página en | Ouvrez la page dans | Seite in Chrome | Apri la pagina in | Otwórz stronę w
  {"Chrome, turn GPS on,", "Chrome, ligue o GPS e", "Chrome, activa GPS y", "Chrome, activez GPS,", "\366ffnen, GPS an, dann", "Chrome, attiva GPS,", "Chrome, w\203\200cz GPS,"},  // Chrome, ligue o GPS e | Chrome, activa GPS y | Chrome, activez GPS, | öffnen, GPS an, dann | Chrome, attiva GPS, | Chrome, włącz GPS,
  {"then Pocket mode.", "o Modo bolso.", "el Modo bolsillo.", "puis Mode poche.", "Taschenmodus.", "poi Modalit\340 tasca.", "i Tryb kieszonkowy."},  // o Modo bolso. | el Modo bolsillo. | puis Mode poche. | Taschenmodus. | poi Modalità tasca. | i Tryb kieszonkowy.
  {"GPS 6/8 phone %lus%s", "GPS 6/8 telem %lus%s", "GPS 6/8 m\363vil %lus%s", "GPS 6/8 t\351l. %lus%s", "GPS 6/8 Tel. %lus%s", "GPS 6/8 tel. %lus%s", "GPS 6/8 tel. %lus%s"},  // GPS 6/8 telem %lus%s | GPS 6/8 móvil %lus%s | GPS 6/8 tél. %lus%s | GPS 6/8 Tel. %lus%s | GPS 6/8 tel. %lus%s | GPS 6/8 tel. %lus%s
  {"no GPS fix yet", "ainda sem posi\347\343o", "a\372n sin posici\363n", "pas encore de fix", "noch kein GPS-Fix", "ancora nessun fix", "jeszcze brak pozycji"},  // ainda sem posição | aún sin posición | pas encore de fix | noch kein GPS-Fix | ancora nessun fix | jeszcze brak pozycji
  {"course %d %s", "rumo %d %s", "rumbo %d %s", "cap %d %s", "Kurs %d %s", "rotta %d %s", "kurs %d %s"},  // rumo %d %s | rumbo %d %s | cap %d %s | Kurs %d %s | rotta %d %s | kurs %d %s
  {"course -- (standing)", "rumo -- (parado)", "rumbo -- (parado)", "cap -- (arr\352t)", "Kurs -- (steht)", "rotta -- (fermo)", "kurs -- (post\363j)"},  // rumo -- (parado) | rumbo -- (parado) | cap -- (arrêt) | Kurs -- (steht) | rotta -- (fermo) | kurs -- (postój)
  {"readings %d", "leituras %d", "lecturas %d", "mesures %d", "Messungen %d", "letture %d", "odczyty %d"},  // leituras %d | lecturas %d | mesures %d | Messungen %d | letture %d | odczyty %d
  {"S%d auto, %ldm ago", "S%d auto, %ldm atr\341s", "S%d auto, hace %ldm", "S%d auto, \340 %ldm", "S%d auto, vor %ldm", "S%d auto, %ldm fa", "S%d auto, %ldm temu"},  // S%d auto, %ldm atrás | S%d auto, hace %ldm | S%d auto, à %ldm | S%d auto, vor %ldm | S%d auto, %ldm fa | S%d auto, %ldm temu
  {"S%d  auto stops on", "S%d  auto ligado", "S%d  auto activo", "S%d  auto activ\351", "S%d  Auto an", "S%d  auto attivo", "S%d  auto w\203."},  // S%d  auto ligado | S%d  auto activo | S%d  auto activé | S%d  Auto an | S%d  auto attivo | S%d  auto wł.
  {"S%d  auto stops off", "S%d  auto desligado", "S%d  auto apagado", "S%d  auto d\351sactiv\351", "S%d  Auto aus", "S%d  auto spento", "S%d  auto wy\203."},  // S%d  auto desligado | S%d  auto apagado | S%d  auto désactivé | S%d  Auto aus | S%d  auto spento | S%d  auto wył.
  {"SETUP: or Bluetooth", "OU POR BLUETOOTH", "O POR BLUETOOTH", "OU PAR BLUETOOTH", "ODER BLUETOOTH", "O VIA BLUETOOTH", "LUB PRZEZ BLUETOOTH"},  // OU POR BLUETOOTH | O POR BLUETOOTH | OU PAR BLUETOOTH | ODER BLUETOOTH | O VIA BLUETOOTH | LUB PRZEZ BLUETOOTH
  {"pick %s", "escolha %s", "elige %s", "choisir %s", "w\344hle %s", "scegli %s", "wybierz %s"},  // escolha %s | elige %s | choisir %s | wähle %s | scegli %s | wybierz %s
  {"SETUP: join WiFi", "LIGUE-SE AO WI-FI", "CON\311CTATE AL WI-FI", "REJOIGNEZ LE WI-FI", "MIT WLAN VERBINDEN", "CONNETTI AL WI-FI", "PO\213\210CZ Z WI-FI"},  // LIGUE-SE AO WI-FI | CONÉCTATE AL WI-FI | REJOIGNEZ LE WI-FI | MIT WLAN VERBINDEN | CONNETTI AL WI-FI | POŁĄCZ Z WI-FI
  {"pass %s", "passe %s", "clave %s", "mdp %s", "PW %s", "pass %s", "has\203o %s"},  // passe %s | clave %s | mdp %s | PW %s | pass %s | hasło %s
  {"open 192.168.4.1", "abra 192.168.4.1", "abre 192.168.4.1", "ouvrez 192.168.4.1", "\366ffne 192.168.4.1", "apri 192.168.4.1", "otw\363rz 192.168.4.1"},  // abra 192.168.4.1 | abre 192.168.4.1 | ouvrez 192.168.4.1 | öffne 192.168.4.1 | apri 192.168.4.1 | otwórz 192.168.4.1
  {"set radio+targets", "defina r\341dio e alvos", "ajusta radio y spam", "r\351glez radio + spam", "Funk + Spam w\344hlen", "imposta radio e spam", "ustaw radio i spam"},  // defina rádio e alvos | ajusta radio y spam | réglez radio + spam | Funk + Spam wählen | imposta radio e spam | ustaw radio i spam
  {"UPDATING FIRMWARE", "A ATUALIZAR FIRMWARE", "ACTUALIZANDO FIRMWARE", "MISE \300 JOUR FIRMWARE", "FIRMWARE-UPDATE", "AGGIORNO FIRMWARE", "AKTUALIZACJA"},  // A ATUALIZAR FIRMWARE | ACTUALIZANDO FIRMWARE | MISE À JOUR FIRMWARE | FIRMWARE-UPDATE | AGGIORNO FIRMWARE | AKTUALIZACJA
  {"SENDING THE LOG", "A ENVIAR O REGISTO", "ENVIANDO EL REGISTRO", "ENVOI DU JOURNAL", "SENDE DAS PROTOKOLL", "INVIO DEL REGISTRO", "WYSY\213ANIE DZIENNIKA"},  // A ENVIAR O REGISTO | ENVIANDO EL REGISTRO | ENVOI DU JOURNAL | SENDE DAS PROTOKOLL | INVIO DEL REGISTRO | WYSYŁANIE DZIENNIKA
  {"Bluetooth is paused", "Bluetooth em pausa", "Bluetooth en pausa", "Bluetooth en pause", "Bluetooth pausiert", "Bluetooth in pausa", "Bluetooth wstrzymany"},  // Bluetooth em pausa | Bluetooth en pausa | Bluetooth en pause | Bluetooth pausiert | Bluetooth in pausa | Bluetooth wstrzymany
  {" FULL", " CHEIO", " LLENO", " PLEIN", " VOLL", " PIENO", " PE\213NY"},  // CHEIO |  LLENO |  PLEIN |  VOLL |  PIENO |  PEŁNY
  {"BEST", "MELHOR", "MEJOR", "RECORD", "REKORD", "MIGLIOR", "REKORD"},  // MELHOR | MEJOR | RECORD | REKORD | MIGLIOR | REKORD
  {"DIRECT", "DIRETO", "DIRECTO", "DIRECT", "DIREKT", "DIRETTO", "BEZP."},  // DIRETO | DIRECTO | DIRECT | DIREKT | DIRETTO | BEZP.
  {"NEW", "NOVA", "NUEVA", "NOUV.", "NEU", "NUOVA", "NOWY"},  // NOVA | NUEVA | NOUV. | NEU | NUOVA | NOWY
  {"BACK", "VOLTA", "VUELTA", "RETOUR", "ZUR\334CK", "TORNA", "ZN\323W"},  // VOLTA | VUELTA | RETOUR | ZURÜCK | TORNA | ZNÓW
  {"STOPS FULL", "LISTA CHEIA", "LISTA LLENA", "LISTE PLEINE", "LISTE VOLL", "LISTA PIENA", "LISTA PE\213NA"},  // LISTA CHEIA | LISTA LLENA | LISTE PLEINE | LISTE VOLL | LISTA PIENA | LISTA PEŁNA
  {"STOP OK %d", "PARAGEM OK %d", "PARADA OK %d", "ARR\312T OK %d", "HALT OK %d", "SOSTA OK %d", "POST\323J OK %d"},  // PARAGEM OK %d | PARADA OK %d | ARRÊT OK %d | HALT OK %d | SOSTA OK %d | POSTÓJ OK %d
  {"CHECK ANTENNA", "VEJA A ANTENA", "REVISA ANTENA", "VOIR ANTENNE", "ANTENNE OK?", "VEDI ANTENNA", "ANTENA OK?"},  // VEJA A ANTENA | REVISA ANTENA | VOIR ANTENNE | ANTENNE OK? | VEDI ANTENNA | ANTENA OK?
  {"AUTO STOP %d", "PARAGEM AUTO %d", "PARADA AUTO %d", "ARR\312T AUTO %d", "AUTO-HALT %d", "SOSTA AUTO %d", "AUTO POST\323J %d"},  // PARAGEM AUTO %d | PARADA AUTO %d | ARRÊT AUTO %d | AUTO-HALT %d | SOSTA AUTO %d | AUTO POSTÓJ %d
  {"PHONE OK", "TELEM\323VEL OK", "M\323VIL OK", "T\311L. OK", "TELEFON OK", "TELEFONO OK", "TELEFON OK"},  // TELEMÓVEL OK | MÓVIL OK | TÉL. OK | TELEFON OK | TELEFONO OK | TELEFON OK
  {"PAIR FAILED", "N\303O LIGOU", "NO EMPAREJ\323", "NON APPAIR\311", "KOPPELFEHLER", "NON ASSOCIATO", "NIE PO\213\210CZONO"},  // NÃO LIGOU | NO EMPAREJÓ | NON APPAIRÉ | KOPPELFEHLER | NON ASSOCIATO | NIE POŁĄCZONO
  {"TRACKING L%u", "A SEGUIR L%u", "SIGUE L%u", "SUIVI L%u", "VERFOLGE L%u", "SEGUO L%u", "\215LEDZ\212 L%u"},  // A SEGUIR L%u | SIGUE L%u | SUIVI L%u | VERFOLGE L%u | SEGUO L%u | ŚLEDZĘ L%u
  {"FORGOT PHONES", "ESQUECIDOS", "OLVIDADOS", "OUBLI\311S", "GEL\326SCHT", "DIMENTICATI", "ZAPOMNIANO"},  // ESQUECIDOS | OLVIDADOS | OUBLIÉS | GELÖSCHT | DIMENTICATI | ZAPOMNIANO
  {"FORGOTTEN", "ESQUECIDO", "OLVIDADO", "OUBLI\311", "GEL\326SCHT", "DIMENTICATO", "ZAPOMNIANO"},  // ESQUECIDO | OLVIDADO | OUBLIÉ | GELÖSCHT | DIMENTICATO | ZAPOMNIANO
  {"TRY AGAIN", "REPITA", "REPITE", "R\311ESSAYEZ", "NOCHMAL", "RIPROVA", "PON\323W"},  // REPITA | REPITE | RÉESSAYEZ | NOCHMAL | RIPROVA | PONÓW
  {"NEW STOP %d", "PARAGEM %d", "PARADA %d", "ARR\312T %d", "HALT %d", "SOSTA %d", "POST\323J %d"},  // PARAGEM %d | PARADA %d | ARRÊT %d | HALT %d | SOSTA %d | POSTÓJ %d
  {"S%d mid %d n%d", "S%d med %d n%d", "S%d med %d n%d", "S%d m\351d %d n%d", "S%d Med %d n%d", "S%d med %d n%d", "S%d med %d n%d"},  // S%d med %d n%d | S%d med %d n%d | S%d méd %d n%d | S%d Med %d n%d | S%d med %d n%d | S%d med %d n%d
  {"S%d no direct yet", "S%d ainda sem direto", "S%d a\372n sin directo", "S%d pas de direct", "S%d nichts direkt", "S%d niente diretto", "S%d brak bezpo\205r."},  // S%d ainda sem direto | S%d aún sin directo | S%d pas de direct | S%d nichts direkt | S%d niente diretto | S%d brak bezpośr.
  {"no other stop yet", "s\363 h\341 uma paragem", "solo hay una parada", "un seul arr\352t", "nur ein Halt", "una sola sosta", "tylko jeden post\363j"},  // só há uma paragem | solo hay una parada | un seul arrêt | nur ein Halt | una sola sosta | tylko jeden postój
  {"S%d STRONGER +%d", "S%d MAIS FORTE +%d", "S%d M\301S FUERTE +%d", "S%d PLUS FORT +%d", "S%d ST\304RKER +%d", "S%d PI\331 FORTE +%d", "S%d MOCNIEJSZY +%d"},  // S%d MAIS FORTE +%d | S%d MÁS FUERTE +%d | S%d PLUS FORT +%d | S%d STÄRKER +%d | S%d PIÙ FORTE +%d | S%d MOCNIEJSZY +%d
  {"NO CLEAR DIFFERENCE", "SEM DIFEREN\307A CLARA", "SIN DIFERENCIA CLARA", "PAS D'\311CART NET", "KAUM UNTERSCHIED", "DIFFERENZA INCERTA", "R\323\217NICA NIEJASNA"},  // SEM DIFERENÇA CLARA | SIN DIFERENCIA CLARA | PAS D'ÉCART NET | KAUM UNTERSCHIED | DIFFERENZA INCERTA | RÓŻNICA NIEJASNA
  {"S%d needs %d more", "S%d faltam %d", "S%d faltan %d", "S%d encore %d", "S%d noch %d", "S%d ancora %d", "S%d jeszcze %d"},  // S%d faltam %d | S%d faltan %d | S%d encore %d | S%d noch %d | S%d ancora %d | S%d jeszcze %d
  {"best S%d mid %d n%d", "m\341x S%d med %d n%d", "m\341x S%d med %d n%d", "max S%d m\351d %d n%d", "max S%d Med %d n%d", "max S%d med %d n%d", "max S%d med %d n%d"},  // máx S%d med %d n%d | máx S%d med %d n%d | max S%d méd %d n%d | max S%d Med %d n%d | max S%d med %d n%d | max S%d med %d n%d
  {"step 2 m each time", "ande 2 m cada vez", "mu\351vete 2 m cada vez", "bougez de 2 m", "jedes Mal 2 m weiter", "spostati di 2 m", "co raz 2 m dalej"},  // ande 2 m cada vez | muévete 2 m cada vez | bougez de 2 m | jedes Mal 2 m weiter | spostati di 2 m | co raz 2 m dalej
  {"hold 1s = new stop", "1s = nova paragem", "1s = nueva parada", "1s = nouvel arr\352t", "1s = neuer Halt", "1s = nuova sosta", "1s = nowy post\363j"},  // 1s = nova paragem | 1s = nueva parada | 1s = nouvel arrêt | 1s = neuer Halt | 1s = nuova sosta | 1s = nowy postój
  {"%d SENDERS HERE", "%d EMISSORES AQUI", "%d EMISORES AQU\315", "%d \311METTEURS ICI", "%d SENDER HIER", "%d EMITTENTI QUI", "%d NADAJNIKI TU"},  // %d EMISSORES AQUI | %d EMISORES AQUÍ | %d ÉMETTEURS ICI | %d SENDER HIER | %d EMITTENTI QUI | %d NADAJNIKI TU
  {"sender %dHz n%d", "emissor %dHz n%d", "emisor %dHz n%d", "\351mett. %dHz n%d", "Sender %dHz n%d", "emitt. %dHz n%d", "nadaj. %dHz n%d"},  // emissor %dHz n%d | emisor %dHz n%d | émett. %dHz n%d | Sender %dHz n%d | emitt. %dHz n%d | nadaj. %dHz n%d
  {"sender learning %d/%d", "emissor: amostra %d/%d", "emisor: muestra %d/%d", "\351metteur: essai %d/%d", "Sender: lerne %d/%d", "emitt.: imparo %d/%d", "nadajnik: ucz\202 %d/%d"},  // emissor: amostra %d/%d | emisor: muestra %d/%d | émetteur: essai %d/%d | Sender: lerne %d/%d | emitt.: imparo %d/%d | nadajnik: uczę %d/%d
  {"sender not heard yet", "emissor: ainda nada", "emisor: a\372n nada", "\351metteur : rien", "Sender: noch nichts", "emitt.: ancora nulla", "nadajnik: nic"},  // emissor: ainda nada | emisor: aún nada | émetteur : rien | Sender: noch nichts | emitt.: ancora nulla | nadajnik: nic
  {"S%d STRONGEST +%d", "S%d O MAIS FORTE +%d", "S%d LA MEJOR +%d", "S%d LE MIEUX +%d", "S%d AM BESTEN +%d", "S%d LA MIGLIORE +%d", "S%d NAJLEPSZY +%d"},  // S%d O MAIS FORTE +%d | S%d LA MEJOR +%d | S%d LE MIEUX +%d | S%d AM BESTEN +%d | S%d LA MIGLIORE +%d | S%d NAJLEPSZY +%d
  {"S%d, now turn", "S%d, agora rode", "S%d, ahora gira", "S%d, tournez", "S%d, jetzt drehen", "S%d, ora gira", "S%d, teraz obr\363\201"},  // S%d, agora rode | S%d, ahora gira | S%d, tournez | S%d, jetzt drehen | S%d, ora gira | S%d, teraz obróć
  {"NO CLEAR DIRECTION", "SEM DIRE\307\303O CLARA", "SIN DIRECCI\323N CLARA", "DIRECTION INCERTAINE", "RICHTUNG UNKLAR", "DIREZIONE INCERTA", "KIERUNEK NIEJASNY"},  // SEM DIREÇÃO CLARA | SIN DIRECCIÓN CLARA | DIRECTION INCERTAINE | RICHTUNG UNKLAR | DIREZIONE INCERTA | KIERUNEK NIEJASNY
  {"S%d none of %u%s", "S%d nada em %u%s", "S%d nada de %u%s", "S%d aucun sur %u%s", "S%d keine von %u%s", "S%d nessuno su %u%s", "S%d \207aden z %u%s"},  // S%d nada em %u%s | S%d nada de %u%s | S%d aucun sur %u%s | S%d keine von %u%s | S%d nessuno su %u%s | S%d żaden z %u%s
  {"weakest S%d %d n%d", "pior S%d %d n%d", "peor S%d %d n%d", "pire S%d %d n%d", "schwach S%d %d n%d", "peggio S%d %d n%d", "s\203aby S%d %d n%d"},  // pior S%d %d n%d | peor S%d %d n%d | pire S%d %d n%d | schwach S%d %d n%d | peggio S%d %d n%d | słaby S%d %d n%d
  {"turn, then hold 1s", "rode e prima 1s", "gira y mant\351n 1s", "tournez, appui 1s", "drehen, dann 1s", "gira, poi tieni 1s", "obr\363\201 i trzymaj 1s"},  // rode e prima 1s | gira y mantén 1s | tournez, appui 1s | drehen, dann 1s | gira, poi tieni 1s | obróć i trzymaj 1s
  {"NE", "NE", "NE", "NE", "NO", "NE", "NE"},  // NE | NE | NE | NO | NE | NE
  {"E", "E", "E", "E", "O", "E", "E"},  // E | E | E | O | E | E
  {"SE", "SE", "SE", "SE", "SO", "SE", "SE"},  // SE | SE | SE | SO | SE | SE
  {"SW", "SO", "SO", "SO", "SW", "SO", "SW"},  // SO | SO | SO | SW | SO | SW
  {"W", "O", "O", "O", "W", "O", "W"},  // O | O | O | W | O | W
  {"NW", "NO", "NO", "NO", "NW", "NO", "NW"},  // NO | NO | NO | NW | NO | NW
};
static const char* tr(const char* en) {
  if (!mstLang) return en;
  for (const auto& r : MST_TEXT)
    if (!strcmp(r[0], en)) return r[mstLang];
  return en;
}

#ifdef MST_GFX_LETTERS
// Letters that the 5 x 7 font of Adafruit GFX does not have: code, 1 = starts one row above the line, five columns.
static const uint8_t MST_LETTER[][7] = {
  {0x80, 0, 0x20, 0x54, 0x54, 0xF8, 0x40},  // ą
  {0x81, 0, 0x38, 0x44, 0x46, 0x45, 0x28},  // ć
  {0x82, 0, 0x38, 0x54, 0x54, 0xD4, 0x18},  // ę
  {0x83, 0, 0x00, 0x51, 0x7F, 0x44, 0x00},  // ł
  {0x84, 0, 0x7C, 0x08, 0x06, 0x05, 0x78},  // ń
  {0x85, 0, 0x48, 0x54, 0x56, 0x55, 0x24},  // ś
  {0x86, 0, 0x44, 0x64, 0x56, 0x4D, 0x44},  // ź
  {0x87, 0, 0x44, 0x64, 0x55, 0x4C, 0x44},  // ż
  {0x88, 0, 0x7C, 0x12, 0x11, 0x92, 0x7C},  // Ą
  {0x8A, 0, 0x7F, 0x49, 0x49, 0xC9, 0x41},  // Ę
  {0x8B, 0, 0x7F, 0x48, 0x44, 0x40, 0x40},  // Ł
  {0x8D, 1, 0x48, 0x94, 0x96, 0x95, 0x68},  // Ś
  {0x8E, 1, 0xC4, 0xA4, 0x86, 0x95, 0x8C},  // Ź
  {0x8F, 1, 0xC4, 0xA4, 0x85, 0x94, 0x8C},  // Ż
  {0xC0, 1, 0xF0, 0x29, 0x26, 0x28, 0xF0},  // À
  {0xC1, 1, 0xF0, 0x28, 0x26, 0x29, 0xF0},  // Á
  {0xC3, 1, 0xF2, 0x29, 0x25, 0x2A, 0xF1},  // Ã
  {0xC4, 1, 0xF0, 0x29, 0x24, 0x29, 0xF0},  // Ä
  {0xC7, 0, 0x3E, 0x41, 0xC1, 0x41, 0x22},  // Ç
  {0xC9, 1, 0xFC, 0x94, 0x96, 0x95, 0x84},  // É
  {0xCA, 1, 0xFC, 0x96, 0x95, 0x96, 0x84},  // Ê
  {0xCD, 1, 0x00, 0x84, 0xFE, 0x85, 0x00},  // Í
  {0xD1, 1, 0xFE, 0x09, 0x11, 0x22, 0xFD},  // Ñ
  {0xD3, 1, 0x78, 0x84, 0x86, 0x85, 0x78},  // Ó
  {0xD6, 1, 0x78, 0x85, 0x84, 0x85, 0x78},  // Ö
  {0xD9, 1, 0x7C, 0x81, 0x82, 0x80, 0x7C},  // Ù
  {0xDA, 1, 0x7C, 0x80, 0x82, 0x81, 0x7C},  // Ú
  {0xDC, 1, 0x7C, 0x81, 0x80, 0x81, 0x7C},  // Ü
  {0xDF, 0, 0xFC, 0x4A, 0x4A, 0x4A, 0x34},  // ß
  {0xE0, 0, 0x20, 0x55, 0x56, 0x78, 0x40},  // à
  {0xE1, 0, 0x20, 0x54, 0x56, 0x79, 0x40},  // á
  {0xE3, 0, 0x22, 0x55, 0x55, 0x7A, 0x41},  // ã
  {0xE4, 0, 0x20, 0x55, 0x54, 0x79, 0x40},  // ä
  {0xE7, 0, 0x38, 0x44, 0xC4, 0x44, 0x28},  // ç
  {0xE8, 0, 0x38, 0x55, 0x56, 0x54, 0x18},  // è
  {0xE9, 0, 0x38, 0x54, 0x56, 0x55, 0x18},  // é
  {0xEA, 0, 0x38, 0x56, 0x55, 0x56, 0x18},  // ê
  {0xED, 0, 0x00, 0x44, 0x7E, 0x41, 0x00},  // í
  {0xF3, 0, 0x38, 0x44, 0x46, 0x45, 0x38},  // ó
  {0xF5, 0, 0x3A, 0x45, 0x45, 0x46, 0x39},  // õ
  {0xF6, 0, 0x38, 0x45, 0x44, 0x45, 0x38},  // ö
  {0xF9, 0, 0x3C, 0x41, 0x42, 0x20, 0x7C},  // ù
  {0xFA, 0, 0x3C, 0x40, 0x42, 0x21, 0x7C},  // ú
  {0xFC, 0, 0x3C, 0x41, 0x40, 0x21, 0x7C},  // ü
};
template <class G> static void mstPrint(G& g, int x, int y, const char* s, uint16_t color, uint8_t size) {
  g.setTextSize(size);
  g.setTextColor(color);
  for (; *s; s++, x += 6 * size) {
    uint8_t c = (uint8_t)*s;
    if (c < 0x80) {
      g.setCursor(x, y);
      g.write(c);
      continue;
    }
    for (const auto& m : MST_LETTER) {
      if (m[0] != c) continue;
      for (int i = 0; i < 5; i++)
        for (int r = 0; r < 8; r++)
          if (m[2 + i] >> r & 1) g.fillRect(x + i * size, y + (r - m[1]) * size, size, size, color);
      break;
    }
  }
}
#else
static const char MST_PL_BASE[] = "acelnszzACELNSZZ";  // the letters 0x80 to 0x8F without their marks
// The same text for the phone page
static String mstUtf8(const char* s) {
  static const char* const PL[] = {"ą", "ć", "ę", "ł", "ń", "ś", "ź", "ż", "Ą", "Ć", "Ę", "Ł", "Ń", "Ś", "Ź", "Ż"};
  String o;
  for (; *s; s++) {
    uint8_t c = (uint8_t)*s;
    if (c < 0x80) o += (char)c;
    else if (c < 0x90) o += PL[c - 0x80];
    else {
      const char b[3] = {(char)(0xC0 | c >> 6), (char)(0x80 | (c & 0x3F)), 0};
      o += b;
    }
  }
  return o;
}
#endif
