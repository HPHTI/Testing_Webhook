// const port = process.env.PORT || 3000;
// const verifyToken = process.env.VERIFY_TOKEN;
// Puente Meta -> .NET (Render). Dependencias: express, axios (https y crypto vienen con Node).
//
// Variables de entorno en Render (tienen prioridad sobre los valores por defecto):
//   VERIFY_TOKEN        token de verificacion que capturas en Meta
//   APP_SECRET          App Secret de la app de Meta. Debe ser el MISMO que MetaWebhook:AppSecret en .NET
//   TARGET_URL          por defecto https://ppa.tnghph.com.mx:222/Testing
//   FORWARD_TIMEOUT_MS  por defecto 1800000 (30 min)
//   PORT                la asigna Render

const express = require('express');
const axios = require('axios');
const https = require('https');
const crypto = require('crypto');

const app = express();

// Guarda el cuerpo CRUDO ademas del JSON: la firma solo es valida sobre los bytes originales.
app.use(express.json({
  limit: '5mb',
  verify: (req, res, buf) => { req.rawBody = buf; }
}));

const VALOR_DE_PRUEBA = 'Testing';

const port = process.env.PORT || 3000;
const verifyToken = process.env.VERIFY_TOKEN;
const appSecret = process.env.APP_SECRET;
const targetUrl = process.env.TARGET_URL || 'https://ppa.tnghph.com.mx:222/Testing';
const forwardTimeoutMs = Number(process.env.FORWARD_TIMEOUT_MS) || 30 * 60 * 1000;

// Ignora la validacion del certificado SOLO para el reenvio. Quitar cuando el servidor tenga un certificado valido.
const insecureAgent = new https.Agent({ rejectUnauthorized: false });

// ---------------------------------------------------------------------------
// Utilidades
// ---------------------------------------------------------------------------

// Valida X-Hub-Signature-256: "sha256=" + HMAC-SHA256(cuerpo crudo, App Secret), en tiempo constante.
function firmaValida(cabecera, cuerpoCrudo) {
  if (!cabecera || !Buffer.isBuffer(cuerpoCrudo)) return false;
  const esperada = Buffer.from('sha256=' + crypto.createHmac('sha256', appSecret).update(cuerpoCrudo).digest('hex'));
  const recibida = Buffer.from(String(cabecera).trim().toLowerCase());
  return esperada.length === recibida.length && crypto.timingSafeEqual(esperada, recibida);
}

// Ids (wamid) de los mensajes entrantes. Los estados (entregado, leido) no traen "messages".
function idsDeMensajes(body) {
  const ids = [];
  for (const entry of body?.entry ?? []) {
    for (const change of entry?.changes ?? []) {
      const mensajes = change?.value?.messages;
      if (!Array.isArray(mensajes)) continue;
      for (const m of mensajes) if (m?.id) ids.push(m.id);
    }
  }
  return ids;
}

// Ids ya reenviados (24 h, maximo 50 000). Vive en memoria: se pierde si Render reinicia o duerme el servicio.
const TTL_VISTOS_MS = 24 * 60 * 60 * 1000;
const MAX_VISTOS = 50000;
const vistos = new Map(); // id -> expira

function yaVisto(id) {
  const expira = vistos.get(id);
  if (expira === undefined) return false;
  if (expira <= Date.now()) { vistos.delete(id); return false; }
  return true;
}
function marcarVisto(id) {
  vistos.delete(id);
  vistos.set(id, Date.now() + TTL_VISTOS_MS);
  while (vistos.size > MAX_VISTOS) vistos.delete(vistos.keys().next().value);
}
setInterval(() => {
  const ahora = Date.now();
  for (const [id, expira] of vistos) if (expira <= ahora) vistos.delete(id);
}, 10 * 60 * 1000).unref();

// Solo se reintenta cuando es SEGURO: la peticion no llego o el servidor dijo 502/503.
// Timeout, 504 y ECONNRESET son ambiguos (.NET pudo haberla procesado).
const CODIGOS_SIN_LLEGAR = new Set(['ECONNREFUSED', 'ENOTFOUND', 'EAI_AGAIN', 'EHOSTUNREACH', 'ENETUNREACH']);
function esReintentable(error) {
  if (error?.response) return [502, 503].includes(error.response.status);
  return CODIGOS_SIN_LLEGAR.has(error?.code);
}
const dormir = (ms) => new Promise((r) => setTimeout(r, ms));

async function reenviar(cuerpoCrudo, firma) {
  const intentos = 3;
  const esperasMs = [2000, 5000];
  const headers = { 'Content-Type': 'application/json' };
  if (firma) headers['X-Hub-Signature-256'] = firma;

  for (let i = 1; ; i++) {
    try {
      // Cuerpo CRUDO y firma ORIGINAL: .NET valida la firma de punta a punta.
      return await axios.post(targetUrl, cuerpoCrudo, {
        headers,
        transformRequest: [(data) => data],
        maxBodyLength: Infinity,
        timeout: forwardTimeoutMs,
        httpsAgent: insecureAgent
      });
    } catch (error) {
      if (i >= intentos || !esReintentable(error)) throw error;
      console.warn(`⚠️ Intento ${i}/${intentos} fallo (${error.code || error.response?.status}); reintentando...`);
      await dormir(esperasMs[Math.min(i - 1, esperasMs.length - 1)]);
    }
  }
}

// Nunca imprimir VERIFY_TOKEN ni APP_SECRET.
function registrarError(error, ids) {
  console.error(`\n❌ Error al reenviar (${ids.join(', ')}) a ${targetUrl}`);
  if (error.response) {
    const cuerpo = JSON.stringify(error.response.data, null, 2) ?? '';
    console.error(`- Código HTTP: ${error.response.status} ${error.response.statusText}`);
    console.error(`- Cuerpo respuesta: ${cuerpo.slice(0, 2000)}`);
    if (error.response.status === 401) {
      console.error('- Revisa que MetaWebhook:AppSecret en .NET sea igual a APP_SECRET');
    }
  } else if (error.request) {
    console.error(`- No hubo respuesta del servidor. Código: ${error.code || 'sin código'}`);
  } else {
    console.error(`- Error al preparar la solicitud: ${error.message}`);
  }
}

// ---------------------------------------------------------------------------
// Rutas
// ---------------------------------------------------------------------------

// GET: verificacion del webhook
app.get('/', (req, res) => {
  const { 'hub.mode': mode, 'hub.challenge': challenge, 'hub.verify_token': token } = req.query;

  if (mode === 'subscribe' && token === verifyToken) {
    console.log('WEBHOOK VERIFIED');
    res.status(200).send(challenge);
  } else {
    res.status(403).end();
  }
});

// POST: mensajes de Meta
app.post('/', (req, res) => {
  const body = req.body;
    // console.log('User-Agent:', req.get('User-Agent'), '| Firma:', req.get('X-Hub-Signature-256') || 'NO LLEGO', 'Body:', JSON.stringify(body));
  // 1) Firma
  if (!firmaValida(req.get('X-Hub-Signature-256'), req.rawBody)) {
    console.warn('🚫 Peticion rechazada: firma X-Hub-Signature-256 ausente o invalida');
    return res.sendStatus(401);
  }

  // 2) Solo mensajes reales
  const ids = idsDeMensajes(body);
  if (ids.length === 0) {
    console.log('📭 Webhook ignorado (no es mensaje entrante real)');
    return res.sendStatus(200);
  }

  // 3) Duplicados
  const nuevos = ids.filter((id) => !yaVisto(id));
  if (nuevos.length === 0) {
    console.log(`♻️ Duplicado ignorado (${ids.join(', ')})`);
    return res.sendStatus(200);
  }
  nuevos.forEach(marcarVisto);

  // 4) Responder 200 a Meta ya; el reenvio sigue en segundo plano
  res.sendStatus(200);

  const timestamp = new Date().toISOString().replace('T', ' ').slice(0, 19);
  console.log(`\n\n📩 Mensaje entrante recibido ${timestamp} (${nuevos.join(', ')})\n`);
  console.log(JSON.stringify(body, null, 2));

  reenviar(req.rawBody, req.get('X-Hub-Signature-256'))
    .then((response) => {
      console.log('\n✅ Petición enviada con éxito:');
      console.log(`- Código HTTP: ${response.status} ${response.statusText}`);
      console.log(`- Respuesta: ${JSON.stringify(response.data, null, 2)}`);
    })
    .catch((error) => {
      registrarError(error, nuevos);
      // Si seguro no llego, se olvida el id para no descartar una nueva entrega.
      if (esReintentable(error)) nuevos.forEach((id) => vistos.delete(id));
    });
});

app.listen(port, () => {
  console.log(`\nListening on port ${port}`);
  console.log(`Reenviando a: ${targetUrl}\n`);
  if (appSecret === VALOR_DE_PRUEBA) {
    console.warn('⚠️ APP_SECRET es el valor de prueba: los mensajes reales de Meta se rechazaran con 401');
  }
});