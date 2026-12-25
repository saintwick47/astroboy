<!--
Archivo: README.md
Ruta: README.md
-->

# redosint

Auditoría pasiva de redes + OSINT de sector para pentesting autorizado.

## Un solo comando

Con el venv activado:

    redosint
    # o también
    python -m redosint

Abre la ventana y desde ahí elegís qué hacer. No hace falta recordar subcomandos.
Para el paso a paso completo ver [MANUAL.md](MANUAL.md).

## Capas

| Capa | Función |
|---|---|
| `sniff-wifi` | Modo monitor: beacons, probe requests (PNL), identidades EAP. Cero paquetes emitidos. |
| `sniff-lan`  | mDNS/LLMNR/NBNS/DHCP/SSDP/ARP/CDP: inventario de hosts sin escanear. |
| `sweep`      | Barrido pasivo (wire/air/both) o ARP scan activo con `--active`; nodos rankeados y candidatos. |
| `replay`     | Relee un pcap por los parsers EAPOL/MSCHAPv2; opcional `--ssid` para sembrar el BSSID. |
| `evidence`   | Abre un frame de evidencia en Wireshark (`--creds/--wifi/--host`) o lo imprime con `--print` usando tshark. |
| `export-evidence` | Empaqueta los pcaps de una corrida en ZIP con `manifest.json` y SHA256. |
| `creds`      | Credenciales en claro de protocolos legados + NTLMSSP (Type 2/3). Deduplica por identidad. |
| `poison`     | (activo, opt-in) LLMNR/NBNS para forzar NetNTLMv2. Solo con `--profile shadow` u `operator`. |
| `sector`     | ASN → prefijos → dominios → certificados → emails, filtrado por radio. |
| `recover`    | Drena la cola OSINT con backoff, deduplicación y modo sin terceros. |
| `cpe`        | (activo, opt-in) fingerprint y matriz de credenciales por defecto del panel del módem; solo LAN privada y perfiles shadow/operator. |
| `report`     | HTML + JSON + CSV, con `hits` y marcas de tiempo. Secretos solo con `--show-secrets`. |

## Clave y passphrase

Desde 1.2.0 la clave de datos puede protegerse con una passphrase derivada por
scrypt (`n=2**15, r=8, p=1`, 32 MiB, salt de 16 bytes). La clave de datos no
cambia al migrar: el ciphertext existente, las huellas de dedupe y el `key_id`
siguen valiendo y la base no se recifra.

`key.bin` vive junto a la base que cifra (`--db`), no en `data/` fijo.
Bajo `pkexec` el proceso arranca en `/root`: pasá rutas absolutas. La ventana
ya las resuelve antes de lanzar; en la CLI manual, `_absolutas()` solo puede
prefijar `/root`, así que una ruta relativa apunta a otra base.

| comando | efecto |
|---|---|
| `db-passwd` | protege la clave; pide la actual si ya hay una |
| `db-passwd --clear` | vuelve al formato sin passphrase (v1) |
| `--passphrase-fd 0` | toma la passphrase de stdin, antes o después del subcomando |

La passphrase se busca en `--passphrase-fd`, después en `REDOSINT_PASSPHRASE` y
por último en la terminal. Nunca se pregunta al crear una clave, solo al abrir
una v2: sin fuente disponible, el comando corta con
`[error] la clave esta protegida con passphrase`.

Alcance: protege una copia robada de `data/` o un ZIP de evidencia. No protege
contra root en la misma máquina, porque la captura ya corre como root y la clave
está en memoria.

## Evidencia

`--no-pcap` apaga la escritura de pcap. `evidence --creds <id>`, `--wifi <id>` o
`--host <ip>` abre el frame en Wireshark (`--print` usa tshark en consola) y avisa
si el pcap quedó fuera de `data/pcap`; `--strict-root` convierte ese aviso en
error. `export-evidence [--run N]` arma un ZIP con los pcap, `manifest.json` y
SHA256 por archivo, y lista en `manifest['outside']` los que vienen de fuera de
la raíz.

`report --sign` escribe `manifest.sha256`: es un checksum de los archivos, no una
firma criptográfica. Un `manifest.sha256` prueba integridad, no autoría.

`creds-list --json` imprime JSON y enmascara la clave/hash sin
`--show-secrets`; `db-vacuum` ejecuta `VACUUM` y `PRAGMA integrity_check`.

`--pcap-max-total-mb` (default 2048; `0` desactiva) poda al inicio de cada
captura los pcap no referenciados por antigüedad hasta bajar el tope. **El tope
se aplica al arrancar, no al cerrar**: si `data/pcap` tiene 3 GiB y arrancás
`creds` con tope de 2 GiB, se poda antes de capturar el primer frame. Nunca
borra archivos referenciados ni de la corrida actual; si todo está referenciado,
avisa y deja el total por encima. Bloquean el borrado las referencias de
`creds`, `wifi_cred` y `eap`. Las de `hosts` y `bssid` no bloquean y se limpian
al borrar: `evidence --host` de una corrida podada deja de abrir,
`evidence --creds` no.

Los objetivos de `rdap` se ordenan por score: rol del equipo y credenciales
capturadas, con techo de 5 credenciales. Se consulta un bloque por vez, el mejor
host de cada uno; `--muestra` (default 3) agrega hasta esa cantidad de hosts por
bloque a la lista de objetivos.

## Requisitos

- Python 3.10+ (probado en 3.14.10)
- Dependencias Python: `scapy`, `cryptography`, `requests`, `dnspython` (las instala el venv)
- Binarios del sistema: `iw`, `iproute2`, `aircrack-ng`, `tcpdump`, `libpcap`
- Root solo para modo monitor/captura (raw sockets)

## Instalación

    bash scripts/install.sh
    source .venv/bin/activate

El instalador crea `.venv/` dentro del proyecto e instala el paquete en modo editable,
así que `python -m redosint` funciona desde cualquier carpeta.
No usa `sudo`; los binarios del sistema se instalan aparte (el script imprime el comando).

## Interfaz

- `python -m redosint` **sin argumentos**: abre la ventana si hay
  `DISPLAY`/`WAYLAND_DISPLAY` y Tkinter; si no, el menú de texto.
- `python -m redosint gui`: ventana explícita.
- `python -m redosint menu`: menú de texto explícito.

La ventana agrupa **Configuración**, **Qué hacer** y **Filtros de barrido y
sector** en tres pestañas; debajo quedan los resultados (Nodos/Credenciales),
la salida y los botones. Tiene un solo botón **Barrido**, con vantage `auto`:
elige LAN si no hay monitor y WiFi si hay radio. La ventana permite elegir
perfil, vantage, interfaz, monitor, DB, canales y ejecutar init, estado,
monitor, selftest, barrido, sniff-*, poison, sector, recover, replay, evidence,
export, crack, hosts, creds-list e informe. Las acciones que necesitan root usan
`pkexec` (GUI) o `sudo` (menú).

## Uso por CLI (opcional)

    python -m redosint init

    # monitor (root)
    sudo .venv/bin/python -m redosint monitor-add wlan0 --mon mon0

    # captura pasiva, sin emitir nada (root)
    sudo .venv/bin/python -m redosint sniff-all --iface wlan0 --mon mon0 --no-local-tx

    # barrido automático: elige LAN si no hay monitor, WiFi si hay radio
    # contexto de red (sin escanear): IP/prefijo/red/gateway/tipo/seguridad
    .venv/bin/python -m redosint red --iface enp6s0

    sudo .venv/bin/python -m redosint sweep --seconds 900

    # LAN sin WiFi: sniff-all sigue el vantage wire
    sudo .venv/bin/python -m redosint sniff-all --iface enp6s0 \
        --vantage-type wire --seconds 900

    # barrido LAN puro, sin monitor
    sudo .venv/bin/python -m redosint sweep --iface enp6s0 \
        --vantage-type wire --seconds 900

    # ARP scan activo del prefijo local (emite; requiere SHADOW/OPERATOR)
    sudo .venv/bin/python -m redosint sweep --active --vantage-type wire \
      --iface enp6s0 --profile shadow --timeout 2 --max-hosts 1024 \
      --arp-rate 5 --skip-gateway --mac-random

    # barrido pasivo 15 min, ambos vantages (wire eth0 + monitor mon0)
    sudo .venv/bin/python -m redosint sweep --iface eth0 --mon mon0 \
        --wifi-iface wlan0 --seconds 900 \
        --match 'coop|192\.168\.1\.' --provider 'Cooperativa'

    # OSINT de sector
    python -m redosint sector --name "Cooperativa X" --domain coopx.com.ar \
        --lat -34.60 --lon -58.38 --radius 15

    # drenar cola (rate en req/s, max de ítems)
    python -m redosint recover --rate 0.7 --max 200

    # corpus offline
    python -m redosint replay --pcap /tmp/lab.pcap --ssid LabNet --db /tmp/lab.db

    # abrir la evidencia de un nodo/credencial (Wireshark o tshark)
    python -m redosint evidence --host 192.168.101.1 --print
    python -m redosint evidence --creds 1
    python -m redosint evidence --wifi 2 --print

    # credenciales en JSON (secretos enmascarados sin --show-secrets)
    python -m redosint creds-list --json

    # empaquetar pcaps de una corrida con manifiesto SHA256
    python -m redosint export-evidence --run 1 --out informes

    # informe con manifiesto de integridad sha256
    python -m redosint report --sign

    # compactar y verificar la DB
    python -m redosint db-vacuum

    # material WPA (PMKID/EAPOL/MSCHAP) a hashcat
    python -m redosint export --run 1
    python -m redosint crack  --run 1

    # titular de bloques por RDAP (HTTP; requiere shadow/operator)
    python -m redosint rdap --profile shadow --max 3

    # informes
    python -m redosint report --out informes
    python -m redosint report --show-secrets   # descifra usuario/contraseña/hash

    python -m redosint status

### Flags

- `sniff-wifi`/`sniff-all` escuchan WiFi en `--mon` (por defecto `mon0`); `--iface` es
  para LAN/credenciales. `sniff-wifi --iface mon0` NO es correcto: usá `--mon mon0`.
- `--no-local-tx`: no emite en la LAN (omite `poison`). Es lo que ve el objetivo.
- `--no-third-party`: no consulta APIs HTTP de terceros (crt.sh, RDAP, InternetDB,
  mylnikov); el DNS se mantiene. En `sector`, el ASN sale solo de Team Cymru y no hay
  geolocalización de BSSID; en `recover`, los ítems se marcan `skip` sin reintentar.
- `--paranoid`: alias deprecado de `--no-local-tx --no-third-party`.
- `--no-pcap`: desactiva la escritura de evidencia pcap. Por defecto cada sniffer
  escribe su propio archivo con tag (`...-wifi-...pcap`, `...-eapol-...pcap`, etc.).
- `--pcap-max-mb` y `--pcap-rotate-seconds`: rotación por tamaño y tiempo.
- `poison` emite paquetes; `cpe` emite HTTP. Ambos se rechazan en GHOST y se
  habilitan solo con `shadow`/`operator`; `sniff-all` avisa si incluye poison.

## Perfiles

GHOST es el perfil por defecto: **cero emisión**. Los módulos de paquetes emiten
solo por `netguard.tx()`; `cpe` usa HTTP y se bloquea por perfil y alcance local.

| Perfil | TX | Uso |
|---|---|---|
| `ghost` (default) | No | Captura pasiva; poison y cpe se rechazan |
| `shadow` | Sí | Poison LLMNR/NBNS y cpe con `--profile shadow` |
| `operator` | Sí | Reservado para gemelo/deauth (Fase 6) |

`--vantage-type air` usa monitor mode; `--vantage-type wire` asume espejo/SPAN o hub,
donde no hay radio que silenciar. En `air`, GHOST baja `wpa_supplicant`, fija txpower
bajo y rota la MAC; restaura todo al salir, con `atexit` y `SIGINT`/`SIGTERM`. Si no
puede garantizar cero emisión, la corrida se reporta como `ghost-degraded`.

    # validar la NIC antes de confiar en GHOST
    sudo .venv/bin/python -m redosint selftest --iface mon0 --seconds 10

    # captura GHOST (default)
    sudo .venv/bin/python -m redosint sniff-all --iface wlan0 --mon mon0

    # poison explícito: deja de ser GHOST
    sudo .venv/bin/python -m redosint sniff-all --profile shadow --vantage-type wire

## Deduplicación y evidencia

`creds` no acumula una fila por cada paquete. Cada credencial tiene una huella
`fp` (HMAC-SHA256 con la clave local) y se actualiza en el lugar:

| Columna | Uso |
|---|---|
| `hits` | Cantidad de veces vista |
| `first_ts` / `last_ts` | Primera y última ocurrencia |
| `pcap_file` / `frame_no` | Evidencia de la **primera** ocurrencia |
| `key_id` | Clave con la que se calculó la huella (detecta rotaciones) |
| `nt_user` / `nt_domain` | Identidad NTLM (cifrada) |
| `challenge` / `nt_response` | Challenge del Type 2 y respuesta del Type 3 |
| `hashval` | Línea `user::domain:challenge:ntresponse` (cifrada) |

La huella es `(host, user, domain)` para NTLM y `(proto, host, user, password)` para
texto. En NTLM, `hashval`/`challenge` son **last-wins** (solo la última autenticación
es crackeable); `pcap_file`/`frame_no` son **first-wins**. Si la DB se abre con otra
clave, las filas no se pueden descifrar y quedan con `fp = NULL` (no se fusionan).

`probes` usa `UNIQUE(mac, ssid)` con `hits`, `first_ts` y `last_ts`.
`bssid`, `eap` y `wifi_cred` también guardan `pcap_file`/`frame_no` para abrir la
evidencia con `redosint evidence`.
El rollup conserva la procedencia: no borra de dónde salió el dato.

## CI

GitHub Actions ejecuta `python -m unittest discover -s tests` en cada push y pull
request (`.github/workflows/ci.yml`).

## Auditoría forense: flujo completo

1. Capturá con evidencia pcap habilitada (por defecto). Cada sniffer escribe su
   archivo con `run_id`, secuencia, tag e interfaz, y las filas guardan
   `pcap_file`/`frame_no` (first-wins).
2. Generá el informe con manifiesto de integridad:

       python -m redosint report --sign --out informes

   Salen `informe.html`, `informe.json`, `creds.csv` y `manifest.sha256`.
3. Empaquetá los pcaps de esa corrida:

       python -m redosint export-evidence --run 1 --out informes

   Sale `evidence-run1.zip` con los pcaps y `manifest.json` (SHA256 por archivo).
   El filtro de corrida usa el prefijo `00000N-` del nombre del pcap porque
   `hosts`/`creds`/`bssid` no tienen columna `run_id`.
4. Abrí un frame concreto desde el comando que muestra el HTML/JSON:

       python -m redosint evidence --creds 1 --print
       python -m redosint evidence --host 192.168.101.1

El ZIP y `manifest.sha256` permiten verificar integridad; **no son una firma
criptográfica ni prueban no repudio legal**. Para eso hace falta firmar con una
clave privada externa.

## Publicar una copia limpia

    ./scripts/publish.sh "mensaje del commit"

Hace commit local, arma una copia sin `data/`, `logs/`, `informes/`, DB,
claves ni reportes, y la sube por SSH al repo público. Aborta si encuentra
patrones de secretos o rutas personales.

## Logs

Todo queda en `logs/redosint.log`, en nivel DEBUG, con timestamp, pid, hilo,
archivo:línea, función y traceback completo si hay excepción. Rota a los
5 MB y conserva 5 archivos.

- `REDOSINT_LOG_FILE=/ruta/otro.log` cambia el archivo.
- `REDOSINT_CONSOLE_LEVEL=DEBUG` muestra también el detalle en la terminal.
- En la GUI, **Ver log** abre el archivo desde la ventana.

## Material WPA (Fase 1)

El material de WPA/802.1X vive en `wifi_cred`, no en `creds`:

- `pmkid`: `UNIQUE(pmkid)`.
- `eapol`: `UNIQUE(bssid, sta, ap_nonce, replay)`.
- `mschap`: `UNIQUE(bssid, sta, username)`.

`line` puede quedar NULL si falta el ESSID; se encola la resolución del BSSID
en lugar de inventar una línea. El parser EAPOL y MSCHAPv2 están cubiertos por tests con tramas sintéticas
y recorte de FCS. `sniff-wifi` los arranca junto con `wifi_passive`.

## Esquema y migraciones

La base usa `PRAGMA user_version` y migraciones secuenciales en `redosint/db.py`:

| Versión | Contenido |
|---|---|
| 1 | Esquema base |
| 2 | Dedupe/rollup y columnas de evidencia |
| 3 | Identidad NTLM, `key_id`, `challenge`/`nt_response` |
| 4 | `profile`/`vantage_type` y columnas reservadas de Fase 1/2 |
| 5 | `wifi_cred`: PMKID/EAPOL/MSCHAP con dedupe y `run_id` |

Al abrir la DB se aplican las migraciones pendientes. Regla: **no editar una migración
publicada**; agregar la siguiente. Antes de abrir una DB de producción con una versión
nueva, hacé backup del archivo.

## Tests

    python -m unittest discover -s tests

Cubren flags, migraciones (incluida la ventana de crash y concurrencia), dedupe,
cifrado, NTLM Type 2/3, muestreo de prefijos, reporte, EAP, canal/frecuencia,
probe response, mDNS/ARP, perfiles GHOST/SHADOW y construcción de paquetes
LLMNR/NBNS, barrido, EAPOL y MSCHAPv2, export/crack. Son 376 tests.

## OPSEC

- `cpe` emite HTTP y por defecto NO prueba credenciales: `--defaults` es opt-in.
  perfil `shadow`/`operator` y objetivo privado/local. GHOST lo rechaza.

- Modo monitor: no hay association ni auth.
- Promiscuo en switch: solo broadcast/multicast salvo espejo de puerto.
- Poisoning: detectable por latencia/duplicados; no deja logs en el AP.
- MAC del monitor aleatoria; dwell de canal con jitter; UA rotativo; throttle por request.
- GHOST (default) no emite; `--no-local-tx` es redundante con GHOST.
- `--no-third-party` para no filtrar consultas a APIs.
- `selftest` valida monitor, radiotap y que no haya frames propios.

## Estructura

    redosint/
    ├── pyproject.toml
    ├── requirements.txt
    ├── README.md
    ├── ACTIVAR.txt
    ├── arranque.txt
    ├── .gitignore
    ├── scripts/{install.sh,run_all.sh}
    ├── tools/mkpcap.py
    ├── tests/{test_core.py,test_migrations.py,test_profile.py,test_commands.py,test_sweep.py,test_eapol.py,test_mschapv2.py,test_export.py,test_logsetup.py}
    ├── redosint/            # paquete
    │   ├── cli.py config.py db.py crypto.py util.py
    │   ├── profile.py netguard.py selftest.py ntlm.py
    │   ├── commands.py gui.py menu.py sweep.py replay.py logsetup.py
    │   └── modules/
    ├── data/                # runtime (gitignored)
    ├── logs/                # log rotativo (gitignored)
    └── informes/            # salida (gitignored)

## Alcance de red

- `sweep`/`sniff-lan` son pasivos: en un switch solo ven broadcast/multicast.
- `red` y el inicio de `sweep` muestran interfaz, MAC, IPv4/IPv6, prefijo, gateway, alcance y seguridad de enlace.
- En la GUI, **Configuración → ARP scan activo** habilita `--active` y cambia el perfil a `ghost-arp`; también expone `--arp-rate`, `--include-gateway` y `--mac-random`.
- `sweep`/`sniff-lan` son pasivos: en un switch solo ven broadcast/multicast.
- `sweep --active` emite ARP sobre el prefijo local (capado a /24). Si se omite `--profile` usa `ghost-arp`; `--profile ghost` explícito se rechaza. `--arp-rate` (default 5/s; 0 = burst) baja el ritmo, `--skip-gateway` omite el router por default (`--include-gateway` lo fuerza) y `--mac-random` cambia la MAC durante el scan. No corre captura pasiva en paralelo.
- `lan_passive` carga la caché de vecinos (ARP/ND) al arrancar, sin emitir; IPv6 link-local sólo enriquece por MAC, no crea filas IPv6.
- Para nodos silenciosos en tu LAN hace falta espejo/SPAN o un escaneo activo
  autorizado, que no ejecuta GHOST.
- No se escanea WAN/MAN ni redes de terceros: eso es reconocimiento activo y
  requiere autorización escrita y un alcance de objetivos. Para el espacio
  público usá `sector` (ASN/prefijos/dominios) sin escanear nodos.

## Alcance

Herramienta para auditorías con autorización explícita. El módulo `poison` y la captura
de credenciales en claro solo deben usarse sobre redes propias o con permiso escrito.
