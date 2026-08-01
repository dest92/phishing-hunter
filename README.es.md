# phishing-hunter

Detectá dominios que suplantan tu marca el mismo día en que se registran.

`phishing-hunter` monitorea los logs de [Certificate Transparency](https://certificate.transparency.dev/)
buscando dominios que imitan las marcas que te importan, te avisa por Telegram, y
te da una consola para clasificarlos e investigarlos de forma pasiva.

**No está atado a ningún país, marca ni TLD**: todo lo que busca es configuración.
Ver [Adaptarlo a tus marcas](#adaptarlo-a-tus-marcas).

> 🇬🇧 **[Read it in English →](README.md)**

---

## Por qué Certificate Transparency

Todo certificado TLS de confianza pública se publica en logs CT (append-only) a
los pocos minutos de emitirse. El operador de phishing registra el dominio, lo
pone detrás de Cloudflare, saca un certificado — y ese certificado es público
antes de que salga el primer SMS. Mirando CT encontrás el dominio **antes o al
mismo tiempo** que las víctimas, no días después por un reporte de abuse.

## Por qué buscar la marca literal no alcanza

Esta herramienta existe por un caso concreto y real.

La campaña de smishing en Argentina que originó el proyecto usaba
`persoonal.top/ar` para suplantar a Personal. Buscar `personal` en crt.sh **no
encuentra `persoonal`**: crt.sh matchea por substring, y "persoonal" no contiene
"personal". Un monitor de marca ingenuo no ve absolutamente nada.

Por eso el escáner trabaja en dos capas:

| Capa                  | Consulta                                                   | Qué encuentra                                                     |
| --------------------- | ---------------------------------------------------------- | ----------------------------------------------------------------- |
| **A — substring**     | `%personal%.top`                                           | `personal-pagos.top`, `mipersonal.top`                            |
| **B — typosquatting** | variantes generadas + Levenshtein ≤ N sobre cada resultado | `persoonal.top`, `movisttar.top`, `andreanni.top`, `m0vistar.top` |

La capa B genera letras duplicadas, letras faltantes, homoglifos (`o`→`0`) y
sustituciones por teclas vecinas en QWERTY. El espacio completo de variantes es
demasiado grande para una sola corrida, así que cada corrida toma una **ventana
rotativa**: corridas consecutivas barren todo el espacio en un par de horas,
mientras que las keywords base se consultan siempre.

## Qué hace con cada hallazgo

- **Detecta** — aparece en CT un dominio nuevo que matchea tus keywords.
- **Alerta** — un solo mensaje de Telegram por escaneo (nunca uno por dominio),
  con los dominios _defangeados_ (`persoonal[.]top`) para que nadie los toque
  sin querer desde una notificación.
- **Investiga** — reconocimiento pasivo, a pedido:
  - DNS (A/AAAA/NS/MX/TXT)
  - RDAP: fecha de registro, registrador, estado — **la edad es la señal más
    fuerte que existe**; un dominio registrado hace horas no es casualidad
  - HTTP: status, headers y un fragmento del body
  - **Detección de cloaking**: un body que sea exactamente `404 page not found`
    es el `http.NotFound` de Go, o sea un _traffic gate_ que solo le muestra la
    página de phishing a la víctima apuntada y a todo el resto le devuelve un 404. Fue el hallazgo clave de la investigación original y se marca solo.
- **Clasifica** — estado (`new` / `confirmed` / `false positive` / `taken down`)
  y notas libres por dominio, manejable enteramente desde el teclado
  (`j`/`k` para moverte, `1`–`4` para asignar estado, `x` para seleccionar, `e`
  para expandir, `?` para ver la lista completa). Podés seleccionar varios y
  marcarlos de una: después de un scan con veinte hallazgos, casi todos llevan
  el mismo veredicto.
- **Reporta** — un reporte de abuse pre-armado por dominio, con la evidencia ya
  recolectada: fecha de registro, registrador, nameservers, direcciones, el
  comportamiento HTTP observado, y una aclaración explícita de que la
  investigación fue pasiva. Lo copiás y lo mandás al registrador, al CDN o a tu
  CERT.

---

## Puesta en marcha

**Requisitos:** Node 20.11+, una base Postgres, y dónde hostear una app Next.js.
Los defaults apuntan a los planes gratuitos de [Neon](https://neon.tech) y
[Vercel](https://vercel.com), pero nada es específico de Vercel salvo un paso
del deploy.

```bash
git clone https://github.com/<vos>/phishing-hunter.git
cd phishing-hunter
npm install

# 1. Configuración local
cp .env.example .env.local

# 2. Generar los dos secretos (corrélo dos veces — tienen que ser distintos)
npm run gen-secret     # -> SESSION_SECRET
npm run gen-secret     # -> CRON_SECRET

# 3. Definir la password del panel (se guarda como hash scrypt, no en texto plano)
npm run hash-password  # -> PANEL_PASSWORD_HASH

# 4. Crear el esquema en la base
psql "$DATABASE_URL" -f db/schema.sql
#    (o pegá db/schema.sql en el editor SQL de Neon)

# 5. Verificar y arrancar
npm run check          # lint + typecheck + tests
npm run dev
```

Entrá a <http://localhost:3000>, iniciá sesión y apretá **Scan now**.

### Deploy

1. Subí el repo a GitHub e importalo en Vercel (o corré `npm run build && npm start`
   donde quieras).
2. Cargá las variables de entorno de `.env.example` en el panel de tu hosting.
3. Aplicá `db/schema.sql` a la base de producción.
4. Apuntá un scheduler al escáner (abajo).

### Programar el escáner

El escáner es un endpoint HTTP común, así que sirve cualquier scheduler:

```
POST https://<tu-app>/api/cron/scan
Header: X-Cron-Secret: <tu CRON_SECRET>
```

También se acepta `Authorization: Bearer <CRON_SECRET>`. El secreto va sí o sí
en un **header**: pasarlo por query string no está soportado a propósito, porque
las URLs quedan en logs de acceso, logs de proxy y en el `Referer`.

**El plan gratuito de Vercel permite una sola ejecución de cron por día**, lo
cual no sirve para esto. Usá un scheduler externo: [cron-job.org](https://cron-job.org)
es gratis, tiene granularidad de 1 minuto y soporta headers custom. Cada 15
minutos es un buen default. Un schedule de GitHub Actions o un timer de systemd
funcionan igual de bien.

Si más adelante pasás a Vercel Pro, agregá un `vercel.json` con `crons` — el
endpoint no cambia.

### Alertas de Telegram (opcional)

1. Escribile a [@BotFather](https://t.me/BotFather) → `/newbot` → copiá el token.
2. Mandale cualquier mensaje a tu bot nuevo (el chat tiene que existir antes de
   poder escribirle).
3. Abrí `https://api.telegram.org/bot<TOKEN>/getUpdates` y buscá
   `"chat":{"id":...}`.
4. Configurá `TELEGRAM_BOT_TOKEN` y `TELEGRAM_CHAT_ID`.

Si las dejás vacías, las alertas simplemente quedan desactivadas: el escáner
sigue corriendo y el panel se sigue llenando.

---

## Adaptarlo a tus marcas

Nada de la lógica de detección está hardcodeado. Todo esto es una variable de
entorno, así que podés usarlo para cualquier país, rubro o conjunto de marcas
sin tocar código:

```bash
# Bancos españoles en vez de telcos argentinas
WATCH_KEYWORDS="santander,bbva,caixabank,sabadell,correos"
WATCH_TLDS="top,xyz,shop,cfd,icu"

# O la red más amplia posible (ruidoso — esperá falsos positivos)
WATCH_TLDS=""          # vacío = todos los TLDs
TYPO_MAX_DISTANCE="2"

# Paths propios de la campaña, para la inspección
INSPECT_PATHS="/,/login,/es"

# Nunca alertar sobre dominios propios
IGNORE_DOMAINS="miempresa.com,.miempresa.top"
```

Notas de tuning:

- **`TYPO_MAX_DISTANCE=1`** es preciso, `2` es el punto justo, `3+` es ruido.
  Las marcas de menos de 5 caracteres se saltean el matching difuso: a esa
  longitud, casi todo está a distancia 2 de casi todo.
- **Más keywords cuesta tiempo, no plata.** Cada keyword es una consulta a
  crt.sh con una demora prudente, y el escaneo se autolimita para terminar
  dentro de una función de 60 segundos. Pasadas unas 12 keywords, o subís
  `SCAN_BUDGET_MS` y hosteás en algo sin ese techo de 60s, o asumís que una
  corrida puede quedar truncada (lo reporta como `truncated: true`, y gracias a
  la rotación la corrida siguiente continúa).
- **crt.sh falla seguido.** Los 502 son normales, no un bug. Un término que
  falla se saltea en silencio y se reintenta en la corrida siguiente; el
  contador `terms ok / failed` del encabezado es cómo ves la salud del escáner.
  Nunca te va a despertar porque crt.sh esté teniendo un mal día.

Referencia completa de variables: [`.env.example`](.env.example).

---

## Seguridad

Esta herramienta guarda una lista de infraestructura de phishing viva y puede
hacer que tu servidor consulte hosts controlados por el atacante. Está construida
en consecuencia:

- Login con password única, hasheada con **scrypt**, comparación en tiempo
  constante, tiempo mínimo de respuesta y rate limiting persistido en la base.
- Cookies de sesión firmadas y con vencimiento, `HttpOnly` + `Secure` +
  `SameSite=Lax`, con el vencimiento cubierto por el MAC (nadie puede extender
  su propia sesión).
- Protección CSRF verificando el `Origin` en toda request que modifica estado.
- CSP estricta con nonce por request, más HSTS, `frame-ancestors 'none'`,
  `Referrer-Policy: no-referrer` y `noindex` en todos lados.
- **Defensa contra SSRF**: los objetivos de inspección se referencian por id de
  base de datos (nunca por una URL del usuario), los hostnames se validan de
  forma estricta, y cada dirección resuelta se compara contra rangos privados,
  loopback, link-local, CGNAT y de metadata de nube antes de hacer una sola
  request.
- Los bodies de respuesta tienen tope de tamaño, se les quitan los caracteres de
  control y se renderizan como texto escapado — nunca como HTML, nunca como link
  clickeable.
- Ningún secreto se loguea, se devuelve a un cliente ni se commitea. `.env*`
  está en `.gitignore` salvo el ejemplo con placeholders.

Modelo de amenazas completo, riesgos residuales y cómo reportar una
vulnerabilidad: **[SECURITY.md](SECURITY.md)** (en inglés).

## Alcance legal y ético

`phishing-hunter` hace **únicamente reconocimiento pasivo**: logs CT públicos,
DNS público, RDAP público, y requests `GET` sin autenticar a una lista corta y
configurada de paths del host sospechoso.

No se autentica, no envía datos, no ejecuta JavaScript, no hace fuerza bruta de
rutas, no enumera, no explota ni intenta evadir ningún control de acceso. Es una
herramienta defensiva para detectar suplantación de marca y reportarla a
registradores, CDNs y CERTs.

El uso legal en tu jurisdicción es responsabilidad tuya.

## Accesibilidad

La interfaz se verifica con axe-core (WCAG 2.1 AA) en el login, el dashboard, el
panel de inspección expandido y el layout móvil, más chequeos manuales que axe no
puede hacer: el foco entra al diálogo de atajos, queda atrapado mientras está
abierto, vuelve al control que lo abrió al cerrarse, y el cursor de teclado se
anuncia a lectores de pantalla.

## Licencia

[MIT](LICENSE)
