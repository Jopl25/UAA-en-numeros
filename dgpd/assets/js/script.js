
// =======================================================================
// CONFIGURACIÓN GLOBAL
// =======================================================================
const USE_LOCAL_XLSX = false; // true = usa el archivo local .xlsx | false = Google Sheets
const LOCAL_XLSX_FILE = 'BD_UAA EN NUM.xlsx';
// ID del documento de Google Sheets de donde se extrae la información
// Solo cambiar si el documento cambia
const SPREADSHEET_ID = '1B1-w5BKwALYvyzKYYEyrNa2gIJ5e0z1lT8MsCzVkr6s'; // ID alternativo para pruebas

// Detección 100% automática de entorno según el origen actual:
// - Orígenes locales: http://localhost:5500, http://127.0.0.1:5500, http://localhost:5501, http://127.0.0.1:5501
// - Orígenes de producción: https://jopl25.github.io, https://www.uaa.mx, https://uaa.mx
const ORIGENES_LOCALES_PERMITIDOS = new Set([
    'http://localhost:5500',
    'http://127.0.0.1:5500',
    'http://localhost:5501',
    'http://127.0.0.1:5501'
]);
const ES_CHATBOT_LOCAL = typeof window !== 'undefined' && (
    ORIGENES_LOCALES_PERMITIDOS.has(window.location.origin) ||
    window.location.hostname === 'localhost' ||
    window.location.hostname === '127.0.0.1'
);
const CHATBOT_API_URL_LOCAL = 'http://localhost:3000/api/chat';
const CHATBOT_API_URL_PROD = 'https://chatbot-uaa-en-numeros.onrender.com/api/chat';
const CHATBOT_API_URL = ES_CHATBOT_LOCAL ? CHATBOT_API_URL_LOCAL : CHATBOT_API_URL_PROD;

// En producción (jopl25.github.io, uaa.mx) se refuerza automáticamente la CSP estricta
if (!ES_CHATBOT_LOCAL && typeof document !== 'undefined' && document.head) {
    const metaCspProd = document.createElement('meta');
    metaCspProd.httpEquiv = 'Content-Security-Policy';
    metaCspProd.content = "connect-src 'self' https://docs.google.com https://*.googleusercontent.com https://chatbot-uaa-en-numeros.onrender.com https://*.google-analytics.com https://*.analytics.google.com https://*.googletagmanager.com https://*.g.doubleclick.net https://www.clarity.ms https://*.clarity.ms; upgrade-insecure-requests";
    document.head.appendChild(metaCspProd);
}

// =======================================================================
// UTILIDADES DE SEGURIDAD (prevención de XSS)
// Todo contenido proveniente de Google Sheets, del XLSX local o del
// chatbot debe insertarse mediante setSafeHTML() / safeUrl().
// =======================================================================

// Etiquetas permitidas (formato de texto, tablas, imágenes y SVG decorativo)
const SAFE_TAGS = new Set([
    'a', 'b', 'strong', 'i', 'em', 'u', 's', 'small', 'mark', 'sup', 'sub', 'br', 'hr', 'p',
    'span', 'div', 'ul', 'ol', 'li', 'blockquote', 'code', 'pre',
    'h1', 'h2', 'h3', 'h4', 'h5', 'h6',
    'table', 'thead', 'tbody', 'tfoot', 'tr', 'td', 'th', 'caption',
    'img',
    'svg', 'g', 'path', 'circle', 'ellipse', 'rect', 'line', 'polyline', 'polygon',
    'use', 'text', 'tspan', 'defs', 'clippath', 'lineargradient', 'radialgradient', 'stop'
]);

// Etiquetas que se eliminan por completo junto con su contenido
const DROP_TAGS = new Set([
    'script', 'style', 'iframe', 'frame', 'frameset', 'object', 'embed', 'applet',
    'link', 'meta', 'base', 'form', 'input', 'button', 'textarea', 'select', 'option',
    'template', 'noscript', 'xmp', 'plaintext', 'noembed', 'noframes', 'math',
    'foreignobject', 'animate', 'animatetransform', 'animatemotion', 'set', 'audio', 'video', 'source', 'track'
]);

// Atributos permitidos (además de data-* y aria-*)
const SAFE_ATTRS = new Set([
    'id', 'class', 'style', 'title', 'alt', 'role', 'target', 'rel', 'href', 'src',
    'width', 'height', 'colspan', 'rowspan', 'lang', 'dir',
    'viewbox', 'fill', 'fill-opacity', 'fill-rule', 'clip-path', 'clip-rule', 'opacity', 'stroke', 'stroke-width',
    'stroke-linecap', 'stroke-linejoin', 'stroke-dasharray', 'stroke-dashoffset', 'stroke-opacity',
    'stroke-miterlimit', 'd', 'points', 'cx', 'cy', 'r', 'rx', 'ry', 'x', 'y', 'x1', 'y1', 'x2', 'y2',
    'dx', 'dy', 'transform', 'offset', 'stop-color', 'stop-opacity', 'text-anchor',
    'dominant-baseline', 'font-size', 'font-weight', 'preserveaspectratio', 'xmlns', 'xlink:href'
]);

const SAFE_URL_PROTOCOLS = new Set(['http:', 'https:', 'mailto:', 'tel:']);

/**
 * Devuelve la URL si es segura (http, https, mailto, tel, relativa o ancla).
 * Cualquier otro esquema (javascript:, data:, vbscript:, etc.) se reemplaza por '#'.
 */
function safeUrl(url, { allowDataImage = false } = {}) {
    const raw = String(url ?? '').trim();
    if (!raw) return '';
    // Se eliminan caracteres de control/espacios que los navegadores ignoran (p. ej. "java\tscript:")
    const compact = raw.replace(/[\u0000-\u0020\u007F-\u009F]/g, '');
    // Los navegadores interpretan //host y \\host como URL externa aunque no tenga esquema.
    // Se admiten rutas relativas y anclas, pero no referencias protocol-relative.
    if (/^[\\/]{2}/.test(compact)) return '#';
    const match = compact.match(/^([a-z][a-z0-9+.\-]*):/i);
    if (!match) return raw; // URL relativa, ancla (#) o ruta local
    const protocol = match[1].toLowerCase() + ':';
    if (SAFE_URL_PROTOCOLS.has(protocol)) return raw;
    if (allowDataImage && /^data:image\/(png|jpe?g|gif|webp);base64,/i.test(compact)) return raw;
    return '#';
}

/**
 * Comprueba estilos inline contra escapes y comentarios CSS antes de aceptarlos.
 * El navegador decodifica escapes CSS (por ejemplo, u\\72l() equivale a url()),
 * por lo que la comprobación debe hacerse sobre una forma normalizada.
 */
function hasUnsafeCss(value) {
    const normalized = String(value ?? '')
        .replace(/\/\*[\s\S]*?\*\//g, '')
        .replace(/\\(?:\r\n|[\r\n\f])/g, '')
        .replace(/\\([0-9a-f]{1,6})\s?/gi, (_, hex) => {
            const codePoint = parseInt(hex, 16);
            return codePoint === 0 || codePoint > 0x10ffff ? '\uFFFD' : String.fromCodePoint(codePoint);
        })
        .replace(/\\([^\r\n0-9a-f])/gi, '$1')
        .toLowerCase();
    return /url\s*\(|expression\s*\(|@import|behavior\s*:|-moz-binding|\bbinding\s*:|javascript\s*:|vbscript\s*:|data\s*:/i.test(normalized);
}

function cleanNodeTree(parent) {
    for (const node of Array.from(parent.childNodes)) {
        if (node.nodeType === Node.TEXT_NODE) continue;
        if (node.nodeType !== Node.ELEMENT_NODE) { node.remove(); continue; } // comentarios, etc.

        const tag = node.localName.toLowerCase();
        if (DROP_TAGS.has(tag)) { node.remove(); continue; }
        if (!SAFE_TAGS.has(tag)) {
            // Etiqueta desconocida: se conserva solo su contenido (ya saneado)
            cleanNodeTree(node);
            node.replaceWith(...Array.from(node.childNodes));
            continue;
        }

        for (const attr of Array.from(node.attributes)) {
            const name = attr.name.toLowerCase();
            const value = attr.value;
            const allowed = SAFE_ATTRS.has(name) || /^data-[\w\-]+$/.test(name) || /^aria-[\w\-]+$/.test(name);
            if (!allowed || name.startsWith('on')) { node.removeAttribute(attr.name); continue; }

            if (name === 'href' || name === 'xlink:href') {
                if (tag === 'use') {
                    // <use> solo puede referenciar símbolos internos del documento
                    if (!value.trim().startsWith('#')) node.removeAttribute(attr.name);
                } else {
                    node.setAttribute(attr.name, safeUrl(value));
                }
            } else if (name === 'src') {
                node.setAttribute(attr.name, safeUrl(value, { allowDataImage: true }));
            } else if (name === 'clip-path') {
                if (!/^url\(#[\w\-]+\)$/i.test(value.trim())) {
                    node.removeAttribute(attr.name);
                }
            } else if (name === 'style') {
                if (hasUnsafeCss(value)) {
                    node.removeAttribute(attr.name);
                }
            }
        }

        if (tag === 'a' && (node.getAttribute('target') || '').toLowerCase() === '_blank') {
            node.setAttribute('rel', 'noopener noreferrer');
        }

        cleanNodeTree(node);
    }
}

/** Convierte una cadena HTML en un fragmento DOM saneado (sin ejecutar nada). */
function sanitizeHTML(html) {
    const tpl = document.createElement('template'); // documento inerte: no ejecuta scripts ni carga recursos
    tpl.innerHTML = String(html ?? '');
    cleanNodeTree(tpl.content);
    return tpl.content;
}

/** Reemplazo seguro de `elemento.innerHTML = html`. */
function setSafeHTML(element, html) {
    if (!element) return;
    element.replaceChildren(sanitizeHTML(html));
}

/** Escapa caracteres especiales para interpolar texto plano dentro de HTML o de atributos. */
function escapeHTML(value) {
    return String(value ?? '')
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#39;');
}

/** Obtiene el elemento destino de un hash (#id) sin usar querySelector (evita excepciones con selectores inválidos). */
function getElementFromHash(hash) {
    if (!hash || hash === '#') return null;
    let id = String(hash).replace(/^#/, '');
    try { id = decodeURIComponent(id); } catch (_) { /* hash mal codificado: se usa tal cual */ }
    return id ? document.getElementById(id) : null;
}

let localWorkbookPromise = null;

function getLocalWorkbook() {
    if (!localWorkbookPromise) {
    localWorkbookPromise = fetch(encodeURI(LOCAL_XLSX_FILE))
        .then(res => {
        if (!res.ok) throw new Error(`HTTP Error: ${res.status}`);
        return res.arrayBuffer();
        })
        .then(buffer => XLSX.read(buffer, { type: 'array' }));
    }
    return localWorkbookPromise;
}

// Función para obtener la URL de descarga del CSV
function getCsvUrl(sheetName, useExport = false) {
    if (useExport) {
    return `https://docs.google.com/spreadsheets/d/${SPREADSHEET_ID}/export?format=csv&sheet=${encodeURIComponent(sheetName)}`;
    }
    return `https://docs.google.com/spreadsheets/d/${SPREADSHEET_ID}/gviz/tq?tqx=out:csv&sheet=${encodeURIComponent(sheetName)}`;
}

function fetchSheetData(sheetName, useExport = false) {
    if (USE_LOCAL_XLSX) {
    return getLocalWorkbook().then(wb => {
        const sheet = wb.Sheets[sheetName];
        if (!sheet) {
        console.warn(`Hoja "${sheetName}" no encontrada en el XLSX.`);
        return [];
        }
        return XLSX.utils.sheet_to_json(sheet, {
        header: 1,
        defval: '',
        raw: false
        });
    });
    }

    return fetch(getCsvUrl(sheetName, useExport))
    .then(response => {
        if (!response.ok) throw new Error(`HTTP Error: ${response.status}`);
        return response.text();
    })
    .then(csvText => parseCSV(csvText));
}

function parseCSV(text) {
    let p = '', row = [''], ret = [row], i = 0, r = 0, s = !0, l;
    for (l of text) {
    if ('"' === l) {
        if (s && l === p) row[i] += l;
        s = !s;
    } else if (',' === l && s) l = row[++i] = '';
    else if ('\n' === l && s) {
        if ('\r' === p) row[i] = row[i].slice(0, -1);
        row = ret[++r] = [l = '']; i = 0;
    } else row[i] += l;
    p = l;
    }
    return ret;
}

function animarDato(elemento, objetivo, prefix = '') {
    if (!elemento) return;
    elemento.setAttribute('data-target', objetivo);
    const duration = 1400;
    const startTime = performance.now();
    const update = (currentTime) => {
    const progress = Math.min((currentTime - startTime) / duration, 1);
    const easeOut = 1 - Math.pow(1 - progress, 3);
    elemento.innerText = prefix + Math.floor(easeOut * objetivo).toLocaleString('es-MX');
    if (progress < 1) requestAnimationFrame(update);
    else elemento.innerText = prefix + objetivo.toLocaleString('es-MX');
    };
    requestAnimationFrame(update);
}

const cleanNum = (val) => {
    if (!val) return 0;
    const num = parseInt(String(val).replace(/[^0-9]/g, ''), 10);
    return isNaN(num) ? 0 : num;
};

// 1. Reveal Scroll
const reveals = document.querySelectorAll('.reveal');
const revealObserver = new IntersectionObserver((entries) => {
    entries.forEach(entry => {
    if (entry.isIntersecting) { entry.target.classList.add('active'); }
    });
}, { threshold: 0.1 });
reveals.forEach(el => revealObserver.observe(el));

// 2. Contadores Numéricos
const counters = document.querySelectorAll('.counter');
const countObserver = new IntersectionObserver((entries, observer) => {
    entries.forEach(entry => {
    if (entry.isIntersecting) {
        const counter = entry.target;
        const target = +counter.getAttribute('data-target');
        const prefix = counter.getAttribute('data-prefix') || '';
        const duration = 1400;
        const startTime = performance.now();
        const updateCount = (currentTime) => {
        const elapsed = currentTime - startTime;
        const progress = Math.min(elapsed / duration, 1);
        const easeOut = 1 - Math.pow(1 - progress, 3);
        
        counter.innerText = prefix + Math.floor(easeOut * target).toLocaleString('es-MX');
        
        if (progress < 1) { requestAnimationFrame(updateCount); } 
        else { counter.innerText = prefix + target.toLocaleString('es-MX'); }
        };
        requestAnimationFrame(updateCount);
        observer.unobserve(counter);
    }
    });
}, { threshold: 0.25 });
counters.forEach(counter => countObserver.observe(counter));

// 3. Activación de Barras, Dona y Pictograma
const graphicsObserver = new IntersectionObserver((entries) => {
    entries.forEach(entry => {
    if (entry.isIntersecting) {
        const target = entry.target;
        target.querySelectorAll('.progress-fill').forEach(bar => { 
        if(bar.hasAttribute('data-value') && bar.hasAttribute('data-total')) {
            bar.style.width = ((parseFloat(bar.getAttribute('data-value')) / parseFloat(bar.getAttribute('data-total'))) * 100) + '%';
        } else if (bar.hasAttribute('data-percent')) {
            bar.style.width = bar.getAttribute('data-percent'); 
        }
        });
        target.querySelectorAll('.donut-segment').forEach(seg => { seg.style.strokeDasharray = seg.getAttribute('data-dash'); });
        target.querySelectorAll('.bar-column, .history-bar-col').forEach(col => { col.style.height = col.getAttribute('data-height'); });
        
        if (target.classList.contains('card-gender-pictogram') && !target.dataset.animated) {
        target.dataset.animated = 'true';
        updateGenderPictogram('total');
        }
    }
    });
}, { threshold: 0.1 });
document.querySelectorAll('.card-bars, .card-donut, .offer-box, .card-12, .card-8, .card-7, .card-gender-pictogram').forEach(card => { graphicsObserver.observe(card); });

// 4. Acordeón Interactivo Seguro
const interactiveCards = document.querySelectorAll('.interactive-card:not(.card-hero-metric, .card-mini:has(.gender-details-wrapper))');
interactiveCards.forEach(card => {
    card.addEventListener('click', () => {
    interactiveCards.forEach(otherCard => {
        if (otherCard !== card) otherCard.classList.remove('active');
    });
    card.classList.toggle('active');
    });
});

// 5. Control de Modal y bloqueo de desplazamiento del fondo
function syncModalScrollLock() {
    const algunModalAbierto = document.querySelector('.glass-modal-overlay.open') !== null;
    document.body.classList.toggle('modal-open', algunModalAbierto);
}

const modalCentros = document.getElementById('modalCentros');
const botonAbrirModalCentros = document.getElementById('open-modal-centros');
const botonCerrarModalCentros = document.getElementById('close-modal-centros');

if (modalCentros) {
    if (botonAbrirModalCentros) {
        botonAbrirModalCentros.addEventListener('click', () => {
            modalCentros.classList.add('open');
            syncModalScrollLock();
        });
    }
    if (botonCerrarModalCentros) {
        botonCerrarModalCentros.addEventListener('click', () => {
            modalCentros.classList.remove('open');
            syncModalScrollLock();
        });
    }
    modalCentros.addEventListener('click', function(e) {
        if (e.target === this) {
            this.classList.remove('open');
            syncModalScrollLock();
        }
    });
}

const modalEgresados = document.getElementById('modalEgresados');
const botonAbrirModalEgresados = document.getElementById('open-modal-egresados');
const botonCerrarModalEgresados = document.getElementById('close-modal-egresados');

if (modalEgresados) {
    if (botonAbrirModalEgresados) {
        botonAbrirModalEgresados.addEventListener('click', () => {
            modalEgresados.classList.add('open');
            syncModalScrollLock();
        });
    }
    if (botonCerrarModalEgresados) {
        botonCerrarModalEgresados.addEventListener('click', () => {
            modalEgresados.classList.remove('open');
            syncModalScrollLock();
        });
    }
    modalEgresados.addEventListener('click', function(e) {
        if (e.target === this) {
            this.classList.remove('open');
            syncModalScrollLock();
        }
    });
}

const modalEdades = document.getElementById('modalEdades');
const botonAbrirModalEdades = document.getElementById('open-modal-edades');
const botonCerrarModalEdades = document.getElementById('close-modal-edades');

if (modalEdades) {
    if (botonAbrirModalEdades) {
        botonAbrirModalEdades.addEventListener('click', () => {
            modalEdades.classList.add('open');
            syncModalScrollLock();
        });
    }
    if (botonCerrarModalEdades) {
        botonCerrarModalEdades.addEventListener('click', () => {
            modalEdades.classList.remove('open');
            syncModalScrollLock();
        });
    }
    modalEdades.addEventListener('click', function(e) {
        if (e.target === this) {
            this.classList.remove('open');
            syncModalScrollLock();
        }
    });
}

const modalProcedencia = document.getElementById('modalProcedencia');
const botonAbrirModalProcedencia = document.getElementById('open-modal-procedencia');
const botonCerrarModalProcedencia = document.getElementById('close-modal-procedencia');

if (modalProcedencia) {
    if (botonAbrirModalProcedencia) {
        botonAbrirModalProcedencia.addEventListener('click', () => {
            modalProcedencia.classList.add('open');
            syncModalScrollLock();
        });
    }
    if (botonCerrarModalProcedencia) {
        botonCerrarModalProcedencia.addEventListener('click', () => {
            modalProcedencia.classList.remove('open');
            syncModalScrollLock();
        });
    }
    modalProcedencia.addEventListener('click', function(e) {
        if (e.target === this) {
            this.classList.remove('open');
            syncModalScrollLock();
        }
    });
}

document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') {
        const abiertos = document.querySelectorAll('.glass-modal-overlay.open');
        if (abiertos.length > 0) {
            abiertos.forEach(m => m.classList.remove('open'));
            syncModalScrollLock();
        }
    }
});

// Evitar que al llegar al tope o final de contenedores internos con scroll
// (como Investigadores SNII, Directorio o Tablas) el impulso desplace la página de fondo
document.addEventListener('wheel', (e) => {
    const scrollEl = e.target.closest('.snii-chart, .directory-list.scrollable, .modal-body');
    if (!scrollEl) return;

    const { scrollTop, scrollHeight, clientHeight } = scrollEl;
    const tieneScrollVertical = scrollHeight > clientHeight;

    if (!tieneScrollVertical) {
        if (scrollEl.classList.contains('modal-body')) e.preventDefault();
        return;
    }

    const subiendoEnTope = e.deltaY < 0 && scrollTop <= 0;
    const bajandoEnFinal = e.deltaY > 0 && Math.ceil(scrollTop + clientHeight) >= scrollHeight;

    if (subiendoEnTope || bajandoEnFinal) {
        e.preventDefault();
    }
}, { passive: false });

// 6. Lógica del Pictograma Líquido
const genderData = {
    total: { men: 0, women: 0, x: 0, total: 0 },
    licenciatura: { men: 0, women: 0, x: 0, total: 0 },
    media: { men: 0, women: 0, x: 0, total: 0 },
    especialidades: { men: 0, women: 0, x: 0, total: 0 },
    especialidadesMedicas: { men: 0, women: 0, x: 0, total: 0 },
    maestria: { men: 0, women: 0, x: 0, total: 0 },
    doctorado: { men: 0, women: 0, x: 0, total: 0 }
};

function animateDecimal(id, targetValue) {
    const el = document.getElementById(id);
    const duration = 1200;
    let startTime = null;
    const update = (currentTime) => {
    if (!startTime) startTime = currentTime;
    const progress = Math.min((currentTime - startTime) / duration, 1);
    el.innerText = ((1 - Math.pow(1 - progress, 3)) * targetValue).toFixed(1) + '%';
    if (progress < 1) requestAnimationFrame(update);
    else el.innerText = targetValue.toFixed(1) + '%';
    };
    requestAnimationFrame(update);
}

function updateGenderPictogram(levelKey) {
    const data = genderData[levelKey] || genderData.total;
    const pMan = parseFloat(((data.men / data.total) * 100).toFixed(1));
    const pWoman = parseFloat(((data.women / data.total) * 100).toFixed(1));

    animateDecimal('manPercent', pMan);
    animateDecimal('womanPercent', pWoman);
    document.getElementById('genderCounts').innerText = `${data.men.toLocaleString('es-MX')} Hombres • ${data.women.toLocaleString('es-MX')} Mujeres`;
    
    const nonBinaryTag = document.getElementById('nonBinaryNotice');
    if (data.x > 0) {
    nonBinaryTag.style.display = 'inline-flex';
    document.getElementById('nonBinaryCount').innerText = data.x;
    } else {
    nonBinaryTag.style.display = 'none';
    }

    document.getElementById('manLiquid').setAttribute('y', 200 - ((pMan / 100) * 200));
    document.getElementById('manLiquid').setAttribute('height', (pMan / 100) * 200);
    document.getElementById('womanLiquid').setAttribute('y', 200 - ((pWoman / 100) * 200));
    document.getElementById('womanLiquid').setAttribute('height', (pWoman / 100) * 200);
}

const segmentButtons = document.querySelectorAll('#genderFilter .segment-btn');
segmentButtons.forEach(btn => {
    btn.addEventListener('click', () => {
    segmentButtons.forEach(b => b.classList.remove('active'));
    btn.classList.add('active');
    updateGenderPictogram(btn.getAttribute('data-level'));
    });
});

// 7. Lógica para Seleccionar Barras en Gráficas
function activarGraficaInteractiva(contenedorClase) {
    const container = document.querySelector(contenedorClase);
    if (!container) return;
    const groups = container.querySelectorAll('.chart-bar-group');
    groups.forEach(group => {
    group.addEventListener('click', () => {
        if (group.classList.contains('active')) {
        group.classList.remove('active');
        container.classList.remove('has-active');
        } else {
        groups.forEach(g => g.classList.remove('active'));
        group.classList.add('active');
        container.classList.add('has-active');
        }
    });
    });
}
activarGraficaInteractiva('.history-chart-container');
activarGraficaInteractiva('.bar-chart-container');

// --- NAVEGACIÓN FLOTANTE ARRASTRABLE (DRAG & DROP CON POINTER EVENTS) ---
(function initDraggableNav() {
const wrapper = document.getElementById('floatingNav');
const bubble = document.getElementById('navBubble');
const menu = document.getElementById('navMenu');
const links = menu.querySelectorAll('a');

let isDragging = false;
let hasMoved = false;
let startX = 0, startY = 0;
let initialLeft = 0, initialTop = 0;

bubble.addEventListener('pointerdown', (e) => {
isDragging = true;
hasMoved = false;
startX = e.clientX;
startY = e.clientY;

const rect = wrapper.getBoundingClientRect();
initialLeft = rect.left;
initialTop = rect.top;

// Fija la posición inline para liberar los atributos bottom/right de CSS
wrapper.style.bottom = 'auto';
wrapper.style.right = 'auto';
wrapper.style.left = `${initialLeft}px`;
wrapper.style.top = `${initialTop}px`;

bubble.setPointerCapture(e.pointerId);
});

bubble.addEventListener('pointermove', (e) => {
if (!isDragging) return;

const deltaX = e.clientX - startX;
const deltaY = e.clientY - startY;

// Umbral de 6px para diferenciar entre clic voluntario y arrastre accidental
if (Math.abs(deltaX) > 6 || Math.abs(deltaY) > 6) {
    hasMoved = true;
}

if (hasMoved) {
    // Límites de pantalla para que no se pierda fuera de la vista
    const maxX = window.innerWidth - wrapper.offsetWidth - 16;
    const maxY = window.innerHeight - wrapper.offsetHeight - 16;
    
    const newX = Math.min(Math.max(16, initialLeft + deltaX), maxX);
    const newY = Math.min(Math.max(16, initialTop + deltaY), maxY);

    wrapper.style.left = `${newX}px`;
    wrapper.style.top = `${newY}px`;

    // Ajusta la orientación del popover si la burbuja está muy arriba en la pantalla
    if (newY < 430) {
    menu.style.bottom = 'auto';
    menu.style.top = '70px';
    menu.style.transformOrigin = 'top right';
    } else {
    menu.style.top = 'auto';
    menu.style.bottom = '70px';
    menu.style.transformOrigin = 'bottom right';
    }
}
});

const endDrag = (e) => {
if (!isDragging) return;
isDragging = false;
bubble.releasePointerCapture(e.pointerId);

// Si no hubo desplazamiento, fue un clic: alternar menú
if (!hasMoved) {
    const isOpen = menu.classList.toggle('open');
    wrapper.classList.toggle('menu-open', isOpen);
}
};

bubble.addEventListener('pointerup', endDrag);
bubble.addEventListener('pointercancel', endDrag);

// Cierre y scroll suave al pulsar una opción del menú
links.forEach(link => {
link.addEventListener('click', (e) => {
    e.preventDefault();
    const targetId = link.getAttribute('href');
    const targetSection = document.querySelector(targetId);

    menu.classList.remove('open');
    wrapper.classList.remove('menu-open');

    if (targetSection) {
        targetSection.scrollIntoView({ behavior: 'smooth', block: 'start' });
        history.pushState(null, '', targetId);
    }
});
});

// Cerrar menú al hacer clic fuera
document.addEventListener('pointerdown', (e) => {
if (!wrapper.contains(e.target) && menu.classList.contains('open')) {
    menu.classList.remove('open');
    wrapper.classList.remove('menu-open');
}
});
})();

// --- SECUENCIA DE ONBOARDING DEL TOOLTIP (SIN AUTO-ABRIR MENÚ) ---
setTimeout(() => {
const wrapper = document.getElementById('floatingNav');
if (!wrapper) return;

// Mostrar solo el tooltip indicativo por 4 segundos
wrapper.classList.add('show-tooltip');
setTimeout(() => {
    wrapper.classList.remove('show-tooltip');
}, 4000);
}, 2000);

// --- RECORDATORIO PERIÓDICO DEL TOOLTIP ---
setInterval(() => {
const wrapper = document.getElementById('floatingNav');
if (wrapper && !wrapper.classList.contains('menu-open')) {
    wrapper.classList.add('show-tooltip');
    setTimeout(() => {
        wrapper.classList.remove('show-tooltip');
    }, 4000);
}
}, 25000);

// =========================================================================
// SISTEMA DE ANCLAS CON SCROLL SMOOTH Y COPIADO DE ENLACE EN HEADER
// =========================================================================
let copyToastTimeout;
function showCopyToast(msg) {
    const toast = document.getElementById('copyToast');
    const text = document.getElementById('copyToastText');
    if (!toast) return;
    if (text) text.textContent = msg;
    toast.classList.add('show');
    clearTimeout(copyToastTimeout);
    copyToastTimeout = setTimeout(() => {
        toast.classList.remove('show');
    }, 2800);
}

function copyTextToClipboard(text) {
    if (navigator.clipboard && window.isSecureContext) {
        return navigator.clipboard.writeText(text);
    } else {
        const textArea = document.createElement('textarea');
        textArea.value = text;
        textArea.style.position = 'fixed';
        textArea.style.left = '-999999px';
        textArea.style.top = '-999999px';
        document.body.appendChild(textArea);
        textArea.focus();
        textArea.select();
        return new Promise((resolve, reject) => {
            const ok = document.execCommand('copy');
            textArea.remove();
            ok ? resolve() : reject();
        });
    }
}

function initSmoothScrollAndHeaderLinks() {
    // 1. Delegación para cualquier enlace interno a anclas (#)
    document.addEventListener('click', (e) => {
        const link = e.target.closest('a[href^="#"]');
        if (!link) return;

        const targetId = link.getAttribute('href');
        if (!targetId || targetId === '#') return;

        const targetEl = getElementFromHash(targetId);
        if (targetEl) {
            e.preventDefault();
            targetEl.scrollIntoView({ behavior: 'smooth', block: 'start' });
            history.pushState(null, '', targetId);
        }
    });

    // 2. Soporte para URL con hash al cargar la página
    if (window.location.hash) {
        const scrollToHash = () => {
            const targetEl = getElementFromHash(window.location.hash);
            if (targetEl) {
                targetEl.scrollIntoView({ behavior: 'smooth', block: 'start' });
            }
        };
        if (document.readyState === 'complete') {
            setTimeout(scrollToHash, 300);
        } else {
            window.addEventListener('load', () => setTimeout(scrollToHash, 300));
        }
    }

    // 3. Soporte para evento hashchange
    window.addEventListener('hashchange', () => {
        if (window.location.hash) {
            const targetEl = getElementFromHash(window.location.hash);
            if (targetEl) {
                targetEl.scrollIntoView({ behavior: 'smooth', block: 'start' });
            }
        }
    });

    // 4. Inyección del botón de copiado en cada header#bloque-
    const headers = document.querySelectorAll('header.block-header[id]');
    headers.forEach(header => {
        const tag = header.querySelector('.block-tag');
        if (!tag || tag.querySelector('.block-anchor-btn')) return;

        const copyBtn = document.createElement('button');
        copyBtn.className = 'block-anchor-btn';
        copyBtn.type = 'button';
        copyBtn.setAttribute('aria-label', `Copiar enlace a ${header.id}`);
        copyBtn.title = 'Copiar enlace a este bloque';
        copyBtn.innerHTML = `
            <svg class="anchor-icon-link" viewBox="0 0 24 24" width="13" height="13" fill="none" stroke="currentColor" stroke-width="2.3" stroke-linecap="round" stroke-linejoin="round">
                <path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"></path>
                <path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"></path>
            </svg>
            <svg class="anchor-icon-check" viewBox="0 0 24 24" width="13" height="13" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round" style="display: none;">
                <polyline points="20 6 9 17 4 12"></polyline>
            </svg>
        `;

        tag.appendChild(copyBtn);

        const handleCopy = (e) => {
            e.preventDefault();
            e.stopPropagation();
            const blockId = header.id;
            // Extraer el texto del tag ignorando el botón de ancla
            const tagSpan = tag.querySelector('span:nth-of-type(2)');
            const title = tagSpan 
                ? tagSpan.textContent.trim() 
                : (tag.childNodes[1]?.textContent?.trim() || header.querySelector('.block-title')?.textContent?.trim() || blockId);
            const fullUrl = `${window.location.origin}${window.location.pathname}${window.location.search}#${blockId}`;

            copyTextToClipboard(fullUrl).then(() => {
                history.pushState(null, '', `#${blockId}`);
                
                copyBtn.classList.add('copied');
                const linkIcon = copyBtn.querySelector('.anchor-icon-link');
                const checkIcon = copyBtn.querySelector('.anchor-icon-check');
                if (linkIcon && checkIcon) {
                    linkIcon.style.display = 'none';
                    checkIcon.style.display = 'block';
                }

                showCopyToast(`Enlace copiado: ${title}`);

                setTimeout(() => {
                    copyBtn.classList.remove('copied');
                    if (linkIcon && checkIcon) {
                        linkIcon.style.display = 'block';
                        checkIcon.style.display = 'none';
                    }
                }, 2000);
            }).catch(err => {
                console.error('Error al copiar enlace:', err);
            });
        };

        copyBtn.addEventListener('click', handleCopy);
        tag.addEventListener('click', handleCopy);
    });
}

if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', initSmoothScrollAndHeaderLinks);
} else {
    initSmoothScrollAndHeaderLinks();
}

// =========================================================================
// CONTROL DE VISIBILIDAD DE BLOQUES (pestaña CONTROL)
// =========================================================================
const CONTROL_HOJA_MAP = {
    '01_MATRICULA': 'bloque-01',
    '02_OFERTA_EDUCATIVA': 'bloque-02',
    '03_ACREDITACIONES': 'bloque-03',
    '04_BECAS': 'bloque-04',
    '05_EGRESADOS': 'bloque-05',
    '06_PERSONAL_ACADEMICO': 'bloque-06',
    '07_PROYECTOS_INV': 'bloque-07',
    '08_PUBLICACIONES': 'bloque-08',
    '09_PATENTES': 'bloque-09',
    '10_EDITORIAL': 'bloque-10',
    '11_INFRAESTRUCTURA': 'bloque-11',
    '12_DIRECTORIO': 'bloque-12',
    '13_PERSONAL_ADMINISTRATIVO': 'bloque-13',
    '14_REPORTES': 'bloque-14',
    '15_OTROS': 'bloque-16',
    '16_INCORPORADAS': 'bloque-15',
    'DUDAS': 'bloque-17',
    'CHATBOT': 'chatbot-container'
};

function normalizarTextoControl(valor) {
    return String(valor || '')
        .trim()
        .toUpperCase()
        .normalize('NFD')
        .replace(/[\u0300-\u036f]/g, '');
}

function setElementoVisible(el, visible) {
    if (!el) return;
    if (visible) {
        el.style.removeProperty('display');
        el.removeAttribute('aria-hidden');
    } else {
        el.style.display = 'none';
        el.setAttribute('aria-hidden', 'true');
    }
}

function setBloqueVisible(targetId, visible) {
    const el = document.getElementById(targetId);
    if (!el) return;

    if (targetId === 'chatbot-container') {
        setElementoVisible(el, visible);
        return;
    }

    // Ocultar o mostrar el divisor anterior, el header del bloque y su sección contigua
    const prev = el.previousElementSibling;
    if (prev && prev.classList.contains('block-divider')) {
        setElementoVisible(prev, visible);
    }

    setElementoVisible(el, visible);

    const next = el.nextElementSibling;
    if (next && next.tagName === 'SECTION') {
        setElementoVisible(next, visible);
    }

    // Ocultar o mostrar la entrada correspondiente en el menú flotante
    const navLink = document.querySelector(`#navMenu a[href="#${targetId}"]`);
    const navItem = navLink ? navLink.closest('.nav-menu-item') : null;
    setElementoVisible(navItem, visible);
}

function aplicarControlVisibilidad() {
    fetchSheetData('CONTROL')
        .then(data => {
            if (!Array.isArray(data) || data.length === 0) return;

            for (let i = 0; i < data.length; i++) {
                const row = data[i];
                if (!row || row.length < 2) continue;

                const ver = normalizarTextoControl(row[0]);
                const hoja = normalizarTextoControl(row[1]);

                if (!ver || !hoja) continue;
                if (ver === 'VER' && hoja === 'HOJA') continue;

                const targetId = CONTROL_HOJA_MAP[hoja];
                if (!targetId) continue;

                if (ver === 'NO') {
                    setBloqueVisible(targetId, false);
                } else if (ver === 'SI') {
                    setBloqueVisible(targetId, true);
                }
            }
        })
        .catch(error => {
            console.warn('No se pudo cargar la hoja CONTROL; se muestran todos los bloques por defecto.', error);
        });
}

if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', aplicarControlVisibilidad);
} else {
    aplicarControlVisibilidad();
}

// =========================================================================
// AUTOMATIZACIÓN BLOQUE 01: MATRÍCULA
// =========================================================================
document.addEventListener('DOMContentLoaded', () => {
fetchSheetData('01_Matricula').then(data => {
    
    let totalGlobal = 0, masGlobal = 0, femGlobal = 0, xGlobal = 0;
    let textosInterfase = {};
    let matriculaPorCarrera = [];
    const carrerasMap = new Map();
    
    const nivelesResumen = {
        'Educación Media': { mas: 0, fem: 0, x: 0, total: 0 },
        'Licenciatura': { mas: 0, fem: 0, x: 0, total: 0 },
        'Especialidades': { mas: 0, fem: 0, x: 0, total: 0 },
        'Especialidades Médicas': { mas: 0, fem: 0, x: 0, total: 0 },
        'Maestría': { mas: 0, fem: 0, x: 0, total: 0 },
        'Doctorado': { mas: 0, fem: 0, x: 0, total: 0 }
    };

    const nivelToKey = {
        'Educación Media': 'media',
        'Licenciatura': 'licenciatura',
        'Especialidades': 'especialidades',
        'Especialidades Médicas': 'especialidadesMedicas',
        'Maestría': 'maestria',
        'Doctorado': 'doctorado'
    };

    const parsearRangoEdad = (raw) => {
        const original = String(raw || '').trim();
        if (!original) return null;
        const t = original.toLowerCase().normalize('NFD').replace(/[\u0300-\u036f]/g, '').replace(/\s+/g, ' ');

        // 1. Rangos explícitos tipo "20-24", "20 a 24", "de 20 a 24 años"
        const matchRange = t.match(/(\d+)\s*(?:-|a|al|hasta)\s*(\d+)/);
        if (matchRange) {
            const n1 = parseInt(matchRange[1], 10);
            const n2 = parseInt(matchRange[2], 10);
            const min = Math.min(n1, n2);
            const max = Math.max(n1, n2);
            return {
                key: `range_${min}_${max}`,
                label: `${min} a ${max} años`,
                shortLabel: `${min}-${max}`,
                sortVal: min + 0.1,
                hasUnit: true
            };
        }

        // 2. Menos de X / < X
        const matchLt = t.match(/(?:menos\s+de|<)\s*(\d+)/);
        if (matchLt) {
            const n = parseInt(matchLt[1], 10);
            return {
                key: `lt_${n}`,
                label: `Menos de ${n} años`,
                shortLabel: `< ${n}`,
                sortVal: n - 0.5,
                hasUnit: true
            };
        }

        // 3. X o menos / <= X / ≤ X
        const matchLe = t.match(/(?:(?:<=|≤)\s*(\d+)|(\d+)\s*(?:anos\s*)?o\s*menos)/);
        if (matchLe) {
            const n = parseInt(matchLe[1] || matchLe[2], 10);
            return {
                key: `le_${n}`,
                label: `${n} años o menos`,
                shortLabel: `≤ ${n}`,
                sortVal: n - 0.4,
                hasUnit: true
            };
        }

        // 4. Más de X / > X
        const matchGt = t.match(/(?:mas\s+de|>)\s*(\d+)/);
        if (matchGt) {
            const n = parseInt(matchGt[1], 10);
            return {
                key: `gt_${n}`,
                label: `Más de ${n} años`,
                shortLabel: `> ${n}`,
                sortVal: n + 0.6,
                hasUnit: true
            };
        }

        // 5. X o más / X+ / >= X / ≥ X
        const matchGe = t.match(/(?:(?:>=|≥)\s*(\d+)|(\d+)\s*(?:\+|(?:anos\s*)?o\s*mas))/);
        if (matchGe) {
            const n = parseInt(matchGe[1] || matchGe[2], 10);
            return {
                key: `ge_${n}`,
                label: `${n} años o más`,
                shortLabel: `${n}+`,
                sortVal: n + 0.5,
                hasUnit: true
            };
        }

        // 6. Edad puntual "18", "18 años"
        const matchEq = t.match(/\b(\d{1,3})\b/);
        if (matchEq) {
            const n = parseInt(matchEq[1], 10);
            return {
                key: `eq_${n}`,
                label: `${n} años`,
                shortLabel: `${n}`,
                sortVal: n,
                hasUnit: true
            };
        }

        // 7. Texto no numérico (ej. "Sin especificar")
        return {
            key: `raw_${t.replace(/[^a-z0-9]+/g, '_')}`,
            label: original,
            shortLabel: original,
            sortVal: Number.MAX_SAFE_INTEGER,
            hasUnit: false
        };
    };

    const ordenarRangos = (rangosList) => (
        [...rangosList].sort((a, b) => a.sortVal - b.sortVal || a.label.localeCompare(b.label, 'es'))
    );

    const allRangosMeta = new Map();
    const rangosUnicosByLevel = {
        licenciatura: new Map(),
        media: new Map(),
        especialidades: new Map(),
        especialidadesMedicas: new Map(),
        maestria: new Map(),
        doctorado: new Map()
    };

    const ageDataByLevel = {
        licenciatura: {},
        media: {},
        especialidades: {},
        especialidadesMedicas: {},
        maestria: {},
        doctorado: {}
    };

    // Datos de Lugar de Residencia (Columnas N:T -> índices 13..19)
    const MX_STATES_META = {
        agu: 'Aguascalientes',
        bcn: 'Baja California',
        bcs: 'Baja California Sur',
        cam: 'Campeche',
        chp: 'Chiapas',
        chh: 'Chihuahua',
        coa: 'Coahuila',
        col: 'Colima',
        dur: 'Durango',
        gua: 'Guanajuato',
        gro: 'Guerrero',
        hid: 'Hidalgo',
        jal: 'Jalisco',
        cmx: 'Ciudad de México',
        mex: 'Estado de México',
        mic: 'Michoacán',
        mor: 'Morelos',
        nay: 'Nayarit',
        nel: 'Nuevo León',
        oax: 'Oaxaca',
        pue: 'Puebla',
        que: 'Querétaro',
        roo: 'Quintana Roo',
        slp: 'San Luis Potosí',
        sin: 'Sinaloa',
        son: 'Sonora',
        tab: 'Tabasco',
        tam: 'Tamaulipas',
        tla: 'Tlaxcala',
        ver: 'Veracruz',
        yuc: 'Yucatán',
        zac: 'Zacatecas'
    };

    const MX_STATE_ALIASES = {
        'aguascalientes': 'agu',
        'baja california': 'bcn',
        'baja california norte': 'bcn',
        'baja california sur': 'bcs',
        'campeche': 'cam',
        'chiapas': 'chp',
        'chihuahua': 'chh',
        'coahuila': 'coa',
        'coahuila de zaragoza': 'coa',
        'colima': 'col',
        'durango': 'dur',
        'guanajuato': 'gua',
        'guerrero': 'gro',
        'hidalgo': 'hid',
        'jalisco': 'jal',
        'ciudad de mexico': 'cmx',
        'cdmx': 'cmx',
        'distrito federal': 'cmx',
        'df': 'cmx',
        'mexico': 'mex',
        'estado de mexico': 'mex',
        'edomex': 'mex',
        'michoacan': 'mic',
        'michoacan de ocampo': 'mic',
        'morelos': 'mor',
        'nayarit': 'nay',
        'nuevo leon': 'nel',
        'oaxaca': 'oax',
        'puebla': 'pue',
        'queretaro': 'que',
        'queretaro de arteaga': 'que',
        'quintana roo': 'roo',
        'san luis potosi': 'slp',
        'sinaloa': 'sin',
        'sonora': 'son',
        'tabasco': 'tab',
        'tamaulipas': 'tam',
        'tlaxcala': 'tla',
        'veracruz': 'ver',
        'veracruz de ignacio de la llave': 'ver',
        'yucatan': 'yuc',
        'zacatecas': 'zac'
    };

    const normalizarClaveTexto = (txt) => String(txt || '')
        .trim()
        .toLowerCase()
        .normalize('NFD')
        .replace(/[\u0300-\u036f]/g, '')
        .replace(/[^a-z0-9\s]/g, ' ')
        .replace(/\s+/g, ' ')
        .trim();

    const normalizarNivelResidencia = (raw) => {
        const t = normalizarClaveTexto(raw);
        if (!t || t === 'nivel academico') return null;
        if (t === 'educacion media') return 'media';
        if (t === 'licenciatura') return 'licenciatura';
        if (t === 'especialidades medicas' || t === 'especialidad medica') return 'especialidadesMedicas';
        if (t === 'especialidades' || t === 'especialidad') return 'especialidades';
        if (t === 'maestria') return 'maestria';
        if (t === 'doctorado') return 'doctorado';
        return null;
    };

    const formatearNombreLugar = (raw) => String(raw || '')
        .trim()
        .toLowerCase()
        .split(/\s+/)
        .map((w, idx) => (idx > 0 && ['de', 'del', 'la', 'las', 'los', 'y'].includes(w) ? w : w.charAt(0).toUpperCase() + w.slice(1)))
        .join(' ');

    const crearMapaResidenciaVacio = () => ({
        states: {},
        foreign: {},
        total: 0,
        mas: 0,
        fem: 0,
        x: 0
    });

    const residenceDataByLevel = {
        total: crearMapaResidenciaVacio(),
        media: crearMapaResidenciaVacio(),
        licenciatura: crearMapaResidenciaVacio(),
        especialidades: crearMapaResidenciaVacio(),
        especialidadesMedicas: crearMapaResidenciaVacio(),
        maestria: crearMapaResidenciaVacio(),
        doctorado: crearMapaResidenciaVacio()
    };

    const procedenciaCarrerasMap = new Map();
    const procedenciaPorCarrera = [];
    const procedenciaLugaresMeta = new Map();

    // Detectar dinámicamente si la hoja incluye la columna "Rango Edad" (col D / índice 3)
    const headerRow = data[0] || [];
    const hasAgeColumn = String(headerRow[3] || '').trim().toLowerCase().includes('edad');
    const idxEdad = hasAgeColumn ? 3 : -1;
    const idxMas = hasAgeColumn ? 4 : 3;
    const idxFem = hasAgeColumn ? 5 : 4;
    const idxX = hasAgeColumn ? 6 : 5;
    const idxTextKey = hasAgeColumn ? 8 : 7;

    for (let i = 0; i < data.length; i++) {
        const row = data[i];
        if (!row || row.length === 0) continue;

        // Textos de interfaz (desplazados a col I-L cuando existe Rango Edad)
        const keyTexto = (row[idxTextKey] || '').trim();
        if (keyTexto) {
            textosInterfase[keyTexto] = { 
                h: (row[idxTextKey + 1] || '').trim(),
                i: (row[idxTextKey + 2] || '').trim(),
                j: (row[idxTextKey + 3] || '').trim()
            };
        }

        const nivelOriginal = (row[0] || '').trim();
        if (nivelOriginal && nivelOriginal !== 'Nivel Académico') {
            const centro = (row[1] || '').trim();
            const carrera = (row[2] || '').trim();
            const ageInfo = idxEdad >= 0 ? parsearRangoEdad(row[idxEdad]) : null;
            const mas = cleanNum(row[idxMas]);
            const fem = cleanNum(row[idxFem]);
            const x = cleanNum(row[idxX]);
            const filaTotal = mas + fem + x;

            totalGlobal += filaTotal; 
            masGlobal += mas; 
            femGlobal += fem; 
            xGlobal += x;

            if (nivelesResumen[nivelOriginal]) {
                nivelesResumen[nivelOriginal].mas += mas;
                nivelesResumen[nivelOriginal].fem += fem;
                nivelesResumen[nivelOriginal].x += x;
                nivelesResumen[nivelOriginal].total += filaTotal;
            }

            if (ageInfo) {
                if (!allRangosMeta.has(ageInfo.key)) {
                    allRangosMeta.set(ageInfo.key, ageInfo);
                }
                const lvlKey = nivelToKey[nivelOriginal];
                if (lvlKey && ageDataByLevel[lvlKey]) {
                    if (!rangosUnicosByLevel[lvlKey].has(ageInfo.key)) {
                        rangosUnicosByLevel[lvlKey].set(ageInfo.key, ageInfo);
                    }
                    if (!ageDataByLevel[lvlKey][ageInfo.key]) {
                        ageDataByLevel[lvlKey][ageInfo.key] = { mas: 0, fem: 0, x: 0, total: 0 };
                    }
                    ageDataByLevel[lvlKey][ageInfo.key].mas += mas;
                    ageDataByLevel[lvlKey][ageInfo.key].fem += fem;
                    ageDataByLevel[lvlKey][ageInfo.key].x += x;
                    ageDataByLevel[lvlKey][ageInfo.key].total += filaTotal;
                }
            }

            const carreraKey = `${nivelOriginal}||${centro}||${carrera}`;
            let entry = carrerasMap.get(carreraKey);
            if (!entry) {
                entry = {
                    nivelOriginal,
                    centro,
                    carrera,
                    mas: 0,
                    fem: 0,
                    x: 0,
                    filaTotal: 0,
                    edades: {}
                };
                carrerasMap.set(carreraKey, entry);
                matriculaPorCarrera.push(entry);
            }
            entry.mas += mas;
            entry.fem += fem;
            entry.x += x;
            entry.filaTotal += filaTotal;
            if (ageInfo) {
                if (!entry.edades[ageInfo.key]) {
                    entry.edades[ageInfo.key] = { mas: 0, fem: 0, x: 0, total: 0 };
                }
                entry.edades[ageInfo.key].mas += mas;
                entry.edades[ageInfo.key].fem += fem;
                entry.edades[ageInfo.key].x += x;
                entry.edades[ageInfo.key].total += filaTotal;
            }
        }

        // Procesar columnas N:T (índices 13..19) para Lugar de Procedencia
        const resNivelRaw = (row[13] || '').trim();
        const resLvlKey = normalizarNivelResidencia(resNivelRaw);
        const resLugarRaw = (row[16] || '').trim();
        if (resLvlKey && resLugarRaw) {
            const resMas = cleanNum(row[17]);
            const resFem = cleanNum(row[18]);
            const resX = cleanNum(row[19]);
            const resTotal = resMas + resFem + resX;

            if (resTotal > 0) {
                const lugarNorm = normalizarClaveTexto(resLugarRaw);
                const stateId = MX_STATE_ALIASES[lugarNorm] || null;
                const foreignKey = stateId ? null : lugarNorm;
                const foreignLabel = stateId ? null : formatearNombreLugar(resLugarRaw);

                [residenceDataByLevel.total, residenceDataByLevel[resLvlKey]].forEach(bucket => {
                    if (!bucket) return;
                    bucket.total += resTotal;
                    bucket.mas += resMas;
                    bucket.fem += resFem;
                    bucket.x += resX;
                    if (stateId) {
                        if (!bucket.states[stateId]) {
                            bucket.states[stateId] = { id: stateId, name: MX_STATES_META[stateId], mas: 0, fem: 0, x: 0, total: 0 };
                        }
                        bucket.states[stateId].mas += resMas;
                        bucket.states[stateId].fem += resFem;
                        bucket.states[stateId].x += resX;
                        bucket.states[stateId].total += resTotal;
                    } else if (foreignKey) {
                        if (!bucket.foreign[foreignKey]) {
                            bucket.foreign[foreignKey] = { key: foreignKey, name: foreignLabel, mas: 0, fem: 0, x: 0, total: 0 };
                        }
                        bucket.foreign[foreignKey].mas += resMas;
                        bucket.foreign[foreignKey].fem += resFem;
                        bucket.foreign[foreignKey].x += resX;
                        bucket.foreign[foreignKey].total += resTotal;
                    }
                });

                const resCentro = (row[14] || '').trim() || 'General';
                const resCarrera = (row[15] || '').trim() || 'General';
                const procLugarKey = stateId ? stateId : `foreign:${foreignKey}`;
                const procLugarLabel = stateId ? MX_STATES_META[stateId] : foreignLabel;

                if (!procedenciaLugaresMeta.has(procLugarKey)) {
                    procedenciaLugaresMeta.set(procLugarKey, {
                        key: procLugarKey,
                        label: procLugarLabel,
                        isForeign: !stateId,
                        total: 0
                    });
                }
                procedenciaLugaresMeta.get(procLugarKey).total += resTotal;

                const procCarreraKey = `${resNivelRaw}||${resCentro}||${resCarrera}`;
                let procEntry = procedenciaCarrerasMap.get(procCarreraKey);
                if (!procEntry) {
                    procEntry = {
                        nivelOriginal: resNivelRaw,
                        nivelKey: resLvlKey,
                        centro: resCentro,
                        carrera: resCarrera,
                        mas: 0,
                        fem: 0,
                        x: 0,
                        filaTotal: 0,
                        lugares: {}
                    };
                    procedenciaCarrerasMap.set(procCarreraKey, procEntry);
                    procedenciaPorCarrera.push(procEntry);
                }
                procEntry.mas += resMas;
                procEntry.fem += resFem;
                procEntry.x += resX;
                procEntry.filaTotal += resTotal;
                if (!procEntry.lugares[procLugarKey]) {
                    procEntry.lugares[procLugarKey] = { mas: 0, fem: 0, x: 0, total: 0 };
                }
                procEntry.lugares[procLugarKey].mas += resMas;
                procEntry.lugares[procLugarKey].fem += resFem;
                procEntry.lugares[procLugarKey].x += resX;
                procEntry.lugares[procLugarKey].total += resTotal;
            }
        }
    }

    // 1. Textos
    const b1 = document.getElementById('bloque-01');
    if (b1) {
        if (textosInterfase['PRIMERA LÍNEA']) {
            const b1Tag = document.getElementById('b1-tag-text') || b1.querySelector('.block-tag');
            if (b1Tag) b1Tag.innerText = textosInterfase['PRIMERA LÍNEA'].h;
        }
        if (textosInterfase['LÍNEA PRINCIPAL']) b1.querySelector('.block-title').innerText = textosInterfase['LÍNEA PRINCIPAL'].h;
        if (textosInterfase['INTRODUCCIÓN']) {
        setSafeHTML(b1.querySelector('.block-lead'), `${textosInterfase['INTRODUCCIÓN'].h} <strong>${totalGlobal.toLocaleString('es-MX')} estudiantes</strong> ${textosInterfase['INTRODUCCIÓN'].i} <strong>${textosInterfase['INTRODUCCIÓN'].j}</strong>.`);
        }
        // NUEVO: Fecha de corte automatizada
        if (textosInterfase['FECHA DE CORTE']) {
        b1.querySelector('.block-date').innerText = `Corte al ${textosInterfase['FECHA DE CORTE'].h.toLowerCase()}`;
        }
    }

    const heroLbl = document.querySelector('.hero-metric-label');
    const heroDesc = document.querySelector('.hero-metric-desc');
    const genderTitle = document.querySelector('.gender-card-title-group h3');
    const genderSub = document.querySelector('.gender-card-title-group p');

    if (heroLbl && textosInterfase['TARJETA 1 PRINCIPAL']) setSafeHTML(heroLbl, textosInterfase['TARJETA 1 PRINCIPAL'].h);
    if (heroDesc && textosInterfase['TARJETA 1 SECUNDARIA']) heroDesc.innerText = textosInterfase['TARJETA 1 SECUNDARIA'].h;
    if (genderTitle && textosInterfase['TÍTULO GRÁFICO']) genderTitle.innerText = textosInterfase['TÍTULO GRÁFICO'].h;
    if (genderSub && textosInterfase['SUBTÍTULO']) genderSub.innerText = textosInterfase['SUBTÍTULO'].h;

    // 2. Métrica Central
    animarDato(document.querySelector('.hero-metric-num'), totalGlobal);

    // 3. Tarjetas Mini
    const miniCards = document.querySelectorAll('.card-mini');
    const ordenTarjetas = ['Educación Media', 'Licenciatura', 'Especialidades', 'Especialidades Médicas', 'Maestría', 'Doctorado'];
    miniCards.forEach((card, index) => {
        const datosNivel = nivelesResumen[ordenTarjetas[index]];
        if (!datosNivel) return;
        animarDato(card.querySelector('.mini-num'), datosNivel.total);
        const generosVal = card.querySelectorAll('.gender-val');
        if (generosVal.length >= 3) {
        generosVal[0].innerText = datosNivel.mas.toLocaleString('es-MX');
        generosVal[1].innerText = datosNivel.fem.toLocaleString('es-MX');
        generosVal[2].innerText = datosNivel.x.toLocaleString('es-MX');
        }
    });

    // 4. Género
    if (typeof genderData !== 'undefined') {
        genderData.total = { men: masGlobal, women: femGlobal, x: xGlobal, total: totalGlobal };
        genderData.licenciatura = { men: nivelesResumen['Licenciatura'].mas, women: nivelesResumen['Licenciatura'].fem, x: nivelesResumen['Licenciatura'].x, total: nivelesResumen['Licenciatura'].total };
        genderData.media = { men: nivelesResumen['Educación Media'].mas, women: nivelesResumen['Educación Media'].fem, x: nivelesResumen['Educación Media'].x, total: nivelesResumen['Educación Media'].total };
        genderData.especialidades = { men: nivelesResumen['Especialidades'].mas, women: nivelesResumen['Especialidades'].fem, x: nivelesResumen['Especialidades'].x, total: nivelesResumen['Especialidades'].total };
        genderData.especialidadesMedicas = { men: nivelesResumen['Especialidades Médicas'].mas, women: nivelesResumen['Especialidades Médicas'].fem, x: nivelesResumen['Especialidades Médicas'].x, total: nivelesResumen['Especialidades Médicas'].total };
        genderData.maestria = { men: nivelesResumen['Maestría'].mas, women: nivelesResumen['Maestría'].fem, x: nivelesResumen['Maestría'].x, total: nivelesResumen['Maestría'].total };
        genderData.doctorado = { men: nivelesResumen['Doctorado'].mas, women: nivelesResumen['Doctorado'].fem, x: nivelesResumen['Doctorado'].x, total: nivelesResumen['Doctorado'].total };

        const activeBtn = document.querySelector('#genderFilter .segment-btn.active');
        if (activeBtn && typeof updateGenderPictogram === 'function') {
        updateGenderPictogram(activeBtn.getAttribute('data-level'));
        }
    }

    // 5. Tabla Modal
    const normalizarTextoMat = (txt) => String(txt || '').normalize('NFD').replace(/[\u0300-\u036f]/g, '').toLowerCase();
    const searchMat = document.getElementById('b1-modal-search');
    const countMat = document.getElementById('b1-modal-count');
    const fechaCorteMat = (textosInterfase['FECHA DE CORTE'] && textosInterfase['FECHA DE CORTE'].h) || '';
    if (countMat) countMat.textContent = fechaCorteMat ? 'Corte al ' + fechaCorteMat.toLowerCase() : 'Fecha de corte';
    const tablaMat = document.getElementById('tablaMatricula');
    const tbody = tablaMat ? tablaMat.querySelector('tbody') : null;

    const renderTablaMatricula = (filtro = '') => {
    const q = normalizarTextoMat(filtro.trim());
    const listaMat = q
        ? matriculaPorCarrera.filter(c =>
            normalizarTextoMat(c.carrera).includes(q) ||
            normalizarTextoMat(c.centro).includes(q) ||
            normalizarTextoMat(c.nivelOriginal).includes(q))
        : matriculaPorCarrera;
    if (tbody && listaMat.length === 0) {
        setSafeHTML(tbody, '<tr><td colspan="5" style="text-align:center; padding: 28px; color: var(--text-secondary);">No se encontraron resultados que coincidan con "' + escapeHTML(filtro.trim()) + '".</td></tr>');
        return;
    }
    const expandirPorDefecto = Boolean(q);
    let subtotalesModal = {};
    listaMat.forEach(c => {
        if (!subtotalesModal[c.nivelOriginal]) subtotalesModal[c.nivelOriginal] = { mas: 0, fem: 0, x: 0, total: 0 };
        subtotalesModal[c.nivelOriginal].mas += c.mas;
        subtotalesModal[c.nivelOriginal].fem += c.fem;
        subtotalesModal[c.nivelOriginal].x += c.x;
        subtotalesModal[c.nivelOriginal].total += c.filaTotal;
    });

    let htmlTabla = '';
    let nivelActual = '';
    let centroActual = '';
    let grupoCentro = -1;
    let subtotalCentro = { mas: 0, fem: 0, x: 0, total: 0 };
    listaMat.forEach((c, idx) => {
        if (c.nivelOriginal !== nivelActual) {
        nivelActual = c.nivelOriginal;
        centroActual = '';
        const sub = subtotalesModal[nivelActual];
        htmlTabla += `<tr class="row-level"><td>${escapeHTML(nivelActual.toUpperCase())}</td><td class="text-right">${sub.total.toLocaleString('es-MX')}</td><td class="text-right col-gender">${sub.mas.toLocaleString('es-MX')}</td><td class="text-right col-gender">${sub.fem.toLocaleString('es-MX')}</td><td class="text-right col-gender">${sub.x.toLocaleString('es-MX')}</td></tr>`;
        }
        if (c.centro !== centroActual) {
        centroActual = c.centro;
        grupoCentro++;
        subtotalCentro = { mas: 0, fem: 0, x: 0, total: 0 };
        const centro = listaMat.filter(item => item.nivelOriginal === c.nivelOriginal && item.centro === c.centro);
        subtotalCentro = centro.reduce((s, item) => ({ mas: s.mas + item.mas, fem: s.fem + item.fem, x: s.x + item.x, total: s.total + item.filaTotal }), subtotalCentro);
        htmlTabla += `<tr class="row-center" data-center-group="${grupoCentro}" tabindex="0" role="button" aria-expanded="${expandirPorDefecto ? 'true' : 'false'}" aria-label="Desglosar carreras de ${escapeHTML(c.centro)}"><td><span class="center-cell"><span class="center-toggle" aria-hidden="true"></span><span class="center-icon" aria-hidden="true"></span><span class="center-name">${escapeHTML(c.centro)}</span></span></td><td class="text-right">${subtotalCentro.total.toLocaleString('es-MX')}</td><td class="text-right col-gender">${subtotalCentro.mas.toLocaleString('es-MX')}</td><td class="text-right col-gender">${subtotalCentro.fem.toLocaleString('es-MX')}</td><td class="text-right col-gender">${subtotalCentro.x.toLocaleString('es-MX')}</td></tr>`;
        }
        const nextItem = listaMat[idx + 1];
        const isLastCareer = !nextItem || nextItem.nivelOriginal !== c.nivelOriginal || nextItem.centro !== c.centro;
        htmlTabla += `<tr class="row-career${expandirPorDefecto ? '' : ' is-collapsed'}${isLastCareer ? ' is-last-career' : ''}" data-center-detail="${grupoCentro}"><td><span class="career-cell"><span class="career-icon" aria-hidden="true"></span><span class="career-name">${escapeHTML(c.carrera || 'NA')}</span></span></td><td class="text-right">${c.filaTotal.toLocaleString('es-MX')}</td><td class="text-right col-gender">${c.mas.toLocaleString('es-MX')}</td><td class="text-right col-gender">${c.fem.toLocaleString('es-MX')}</td><td class="text-right col-gender">${c.x.toLocaleString('es-MX')}</td></tr>`;
    });
    
    if (tbody) {
        setSafeHTML(tbody, htmlTabla);
        const toggleCentro = row => {
            const expanded = row.getAttribute('aria-expanded') === 'true';
            row.setAttribute('aria-expanded', String(!expanded));
            tbody.querySelectorAll(`[data-center-detail="${row.dataset.centerGroup}"]`).forEach(detail => { detail.classList.toggle('is-collapsed', expanded); });
        };
        tbody.querySelectorAll('.row-center').forEach(row => {
            row.addEventListener('click', () => toggleCentro(row));
            row.addEventListener('keydown', event => {
                if (event.key === 'Enter' || event.key === ' ') {
                    event.preventDefault();
                    toggleCentro(row);
                }
            });
        });
    }
    };
    renderTablaMatricula();
    if (searchMat) searchMat.addEventListener('input', e => renderTablaMatricula(e.target.value));

    // 6. Tarjeta Distribución por Edad
    const ageStage = document.getElementById('ageChartStage');
    const ageTotalSummary = document.getElementById('ageTotalSummary');
    const ageTopRange = document.getElementById('ageTopRange');
    const ageLegendMen = document.getElementById('ageLegendMen');
    const ageLegendWomen = document.getElementById('ageLegendWomen');
    const ageLegendNb = document.getElementById('ageLegendNb');
    const ageFilterButtons = document.querySelectorAll('#ageFilter .segment-btn');

    const getRangosVisibles = (levelKey) => {
        const map = rangosUnicosByLevel[levelKey];
        return map ? ordenarRangos(map.values()) : [];
    };

    const renderAgeDistribution = (levelKey = 'media') => {
        if (!ageStage) return;
        const mapa = ageDataByLevel[levelKey] || {};
        const rangos = getRangosVisibles(levelKey);
        if (rangos.length === 0) {
            if (ageLegendMen) ageLegendMen.innerText = '(0)';
            if (ageLegendWomen) ageLegendWomen.innerText = '(0)';
            if (ageLegendNb) ageLegendNb.innerText = '(0)';
            setSafeHTML(ageStage, '<div style="text-align:center; padding: 28px; color: var(--text-secondary);">Sin datos de edad disponibles para este nivel.</div>');
            if (ageTotalSummary) ageTotalSummary.innerText = '0 estudiantes';
            if (ageTopRange) ageTopRange.innerText = 'Sin datos';
            return;
        }
        const rangosPiramide = [...rangos].reverse(); // Mayores arriba, menores en la base
        const levelTotal = rangos.reduce((acc, r) => acc + (mapa[r.key]?.total || 0), 0);
        const levelMas = rangos.reduce((acc, r) => acc + (mapa[r.key]?.mas || 0), 0);
        const levelFem = rangos.reduce((acc, r) => acc + (mapa[r.key]?.fem || 0), 0);
        const levelX = rangos.reduce((acc, r) => acc + (mapa[r.key]?.x || 0), 0);
        const maxSide = Math.max(...rangos.map(r => Math.max(mapa[r.key]?.mas || 0, mapa[r.key]?.fem || 0)), 1);

        if (ageLegendMen) ageLegendMen.innerText = `(${levelMas.toLocaleString('es-MX')})`;
        if (ageLegendWomen) ageLegendWomen.innerText = `(${levelFem.toLocaleString('es-MX')})`;
        if (ageLegendNb) ageLegendNb.innerText = `(${levelX.toLocaleString('es-MX')})`;

        let topRango = null;
        let topVal = -1;
        rangos.forEach(r => {
            const v = mapa[r.key]?.total || 0;
            if (v > topVal) {
                topVal = v;
                topRango = r;
            }
        });

        const htmlHeader = `<div class="age-pyramid-header">
            <span class="age-pyramid-header-left">Hombres</span>
            <span class="age-pyramid-header-center">Edad</span>
            <span class="age-pyramid-header-right">Mujeres</span>
        </div>`;

        const htmlBars = rangosPiramide.map(r => {
            const d = mapa[r.key] || { mas: 0, fem: 0, x: 0, total: 0 };
            const etiqueta = r.label;
            const pctTotal = levelTotal > 0 ? ((d.total / levelTotal) * 100).toFixed(1) : '0.0';
            const wMas = d.mas > 0 ? Math.max((d.mas / maxSide) * 100, 1.5).toFixed(2) : '0';
            const wFem = d.fem > 0 ? Math.max((d.fem / maxSide) * 100, 1.5).toFixed(2) : '0';
            const isTop = topRango && r.key === topRango.key && d.total > 0;
            const titleDetalle = `${etiqueta}: ${d.total.toLocaleString('es-MX')} estudiantes (${d.mas.toLocaleString('es-MX')} Hombres · ${d.fem.toLocaleString('es-MX')} Mujeres · ${d.x.toLocaleString('es-MX')} No binario)`;

            return `<div class="age-pyramid-row${isTop ? ' is-top' : ''}" title="${escapeHTML(titleDetalle)}">
                <div class="age-pyramid-side is-left">
                    <span class="age-pyramid-val">${d.mas.toLocaleString('es-MX')}</span>
                    <div class="age-pyramid-track">
                        <div class="age-pyramid-bar is-men" style="width:${wMas}%"></div>
                    </div>
                </div>
                <div class="age-pyramid-center">
                    <span class="age-pyramid-age-lbl">${escapeHTML(etiqueta)}</span>
                    <span class="age-pyramid-sub">${d.total.toLocaleString('es-MX')} (${pctTotal}%)${d.x > 0 ? ` · <span class="age-pyramid-nb">NB: ${d.x}</span>` : ''}</span>
                </div>
                <div class="age-pyramid-side is-right">
                    <div class="age-pyramid-track">
                        <div class="age-pyramid-bar is-women" style="width:${wFem}%"></div>
                    </div>
                    <span class="age-pyramid-val">${d.fem.toLocaleString('es-MX')}</span>
                </div>
            </div>`;
        }).join('');

        setSafeHTML(ageStage, htmlHeader + htmlBars);

        if (ageTotalSummary) {
            ageTotalSummary.innerText = `${levelTotal.toLocaleString('es-MX')} estudiantes distribuidos en ${rangos.length} rangos de edad`;
        }
        if (ageTopRange) {
            if (topRango && topVal > 0) {
                const topPct = levelTotal > 0 ? ((topVal / levelTotal) * 100).toFixed(1) : '0.0';
                ageTopRange.innerText = `${topRango.label} (${topVal.toLocaleString('es-MX')} • ${topPct}%)`;
            } else {
                ageTopRange.innerText = 'Sin datos';
            }
        }
    };

    renderAgeDistribution('media');
    ageFilterButtons.forEach(btn => {
        btn.addEventListener('click', () => {
            ageFilterButtons.forEach(b => b.classList.remove('active'));
            btn.classList.add('active');
            renderAgeDistribution(btn.getAttribute('data-level'));
        });
    });

    // 7. Tabla Modal de Edades por Carrera (desglose por género desplegable debajo de cada carrera)
    const searchEdadMat = document.getElementById('b1-edad-modal-search');
    const countEdadMat = document.getElementById('b1-edad-modal-count');
    const modalEdadFilterButtons = document.querySelectorAll('#b1-edad-modal-filter .segment-btn');
    if (countEdadMat) countEdadMat.textContent = fechaCorteMat ? 'Corte al ' + fechaCorteMat.toLowerCase() : 'Fecha de corte';
    const tablaEdades = document.getElementById('tablaEdades');
    const theadEdades = tablaEdades ? tablaEdades.querySelector('thead') : null;
    const tbodyEdades = tablaEdades ? tablaEdades.querySelector('tbody') : null;
    const tfootEdades = tablaEdades ? tablaEdades.querySelector('tfoot') : null;

    let grupoModalEdadActivo = 'media';
    const validEdadGroups = ['media', 'licenciatura', 'especialidades', 'especialidadesMedicas', 'maestria', 'doctorado'];

    const obtenerRangosDeLista = (items) => {
        const map = new Map();
        items.forEach(item => {
            Object.keys(item.edades || {}).forEach(k => {
                if (!map.has(k) && allRangosMeta.has(k)) {
                    map.set(k, allRangosMeta.get(k));
                }
            });
        });
        return ordenarRangos(map.values());
    };

    const renderTablaEdades = (filtro = '', grupo = grupoModalEdadActivo) => {
        if (!tbodyEdades) return;
        grupoModalEdadActivo = validEdadGroups.includes(grupo) ? grupo : 'media';

        const baseLista = matriculaPorCarrera.filter(c => nivelToKey[c.nivelOriginal] === grupoModalEdadActivo);
        const rangos = obtenerRangosDeLista(baseLista);

        if (theadEdades) {
            const thEdades = rangos.map(r => {
                const unitHtml = r.hasUnit ? '<span class="age-th-unit">años</span>' : '';
                return `<th class="text-right" title="${escapeHTML(r.label)}" aria-label="${escapeHTML(r.label)}"><span class="age-th-range">${escapeHTML(r.shortLabel)}</span>${unitHtml}</th>`;
            }).join('');
            setSafeHTML(theadEdades, `<tr><th>NIVEL, CENTRO ACADÉMICO Y CARRERA</th><th class="text-right col-total">TOTAL</th>${thEdades}</tr>`);
        }

        const q = normalizarTextoMat(filtro.trim());
        const listaMat = q
            ? baseLista.filter(c =>
                normalizarTextoMat(c.carrera).includes(q) ||
                normalizarTextoMat(c.centro).includes(q) ||
                normalizarTextoMat(c.nivelOriginal).includes(q))
            : baseLista;

        const totalCols = 2 + rangos.length;
        if (listaMat.length === 0) {
            setSafeHTML(tbodyEdades, `<tr><td colspan="${totalCols}" style="text-align:center; padding: 28px; color: var(--text-secondary);">No se encontraron resultados que coincidan con "${escapeHTML(filtro.trim())}".</td></tr>`);
            if (tfootEdades) setSafeHTML(tfootEdades, '');
            return;
        }

        const expandirPorDefecto = Boolean(q);
        const sumarEdades = (items) => {
            const acc = { total: 0, mas: 0, fem: 0, x: 0, edades: {} };
            rangos.forEach(r => { acc.edades[r.key] = { mas: 0, fem: 0, x: 0, total: 0 }; });
            items.forEach(item => {
                acc.total += item.filaTotal;
                acc.mas += item.mas;
                acc.fem += item.fem;
                acc.x += item.x;
                rangos.forEach(r => {
                    const src = item.edades[r.key] || { mas: 0, fem: 0, x: 0, total: 0 };
                    acc.edades[r.key].mas += src.mas;
                    acc.edades[r.key].fem += src.fem;
                    acc.edades[r.key].x += src.x;
                    acc.edades[r.key].total += src.total;
                });
            });
            return acc;
        };

        const renderAgeCells = (edadesObj, field = 'total') => rangos.map(r => {
            const cell = edadesObj[r.key] || { mas: 0, fem: 0, x: 0, total: 0 };
            const val = cell[field] || 0;
            return `<td class="text-right">${val.toLocaleString('es-MX')}</td>`;
        }).join('');

        let htmlTabla = '';
        let nivelActual = '';
        let centroActual = '';
        let grupoNivel = -1;
        let grupoCentro = -1;
        let grupoCarrera = -1;
        const expandirNivelPorDefecto = true;
        const mostrarFilaNivel = false;

        const generosFilas = [
            { field: 'mas', label: 'Hombres', cls: 'is-men', dotCls: 'is-men' },
            { field: 'fem', label: 'Mujeres', cls: 'is-women', dotCls: 'is-women' },
            { field: 'x', label: 'No binario (X)', cls: 'is-nb', dotCls: 'is-nb' }
        ];

        const renderGenderSummaryPills = (sub) => `<span class="table-gender-pills"><span class="table-gender-pill"><i class="b6-gender-dot is-men" aria-hidden="true"></i>${sub.mas.toLocaleString('es-MX')} H</span><span class="table-gender-pill"><i class="b6-gender-dot is-women" aria-hidden="true"></i>${sub.fem.toLocaleString('es-MX')} M</span><span class="table-gender-pill"><i class="b6-gender-dot is-nb" aria-hidden="true"></i>${sub.x.toLocaleString('es-MX')} NB</span></span>`;

        listaMat.forEach((c, idx) => {
            if (c.nivelOriginal !== nivelActual) {
                nivelActual = c.nivelOriginal;
                centroActual = '';
                grupoNivel++;
                if (mostrarFilaNivel) {
                    const itemsNivel = baseLista.filter(item => item.nivelOriginal === nivelActual);
                    const subNivel = sumarEdades(itemsNivel);
                    htmlTabla += `<tr class="row-level row-level-expandable" data-level-group="${grupoNivel}" tabindex="0" role="button" aria-expanded="${expandirNivelPorDefecto ? 'true' : 'false'}" aria-label="Desglosar centros de ${escapeHTML(nivelActual)}"><td><span class="level-header-cell"><span class="center-toggle" aria-hidden="true"></span><span class="level-name-wrap"><span>${escapeHTML(nivelActual.toUpperCase())}</span>${renderGenderSummaryPills(subNivel)}</span></span></td><td class="text-right col-total">${subNivel.total.toLocaleString('es-MX')}</td>${renderAgeCells(subNivel.edades)}</tr>`;
                }
            }
            if (c.centro !== centroActual) {
                centroActual = c.centro;
                grupoCentro++;
                const itemsCentro = baseLista.filter(item => item.nivelOriginal === c.nivelOriginal && item.centro === c.centro);
                const subCentro = sumarEdades(itemsCentro);
                const centroOculto = !expandirNivelPorDefecto;
                const centroExpandido = expandirPorDefecto;
                htmlTabla += `<tr class="row-center${centroOculto ? ' is-collapsed' : ''}" data-level-detail="${grupoNivel}" data-center-group="${grupoCentro}" tabindex="0" role="button" aria-expanded="${centroExpandido ? 'true' : 'false'}" aria-label="Desglosar edades por carrera de ${escapeHTML(c.centro)}"><td><span class="center-cell"><span class="center-toggle" aria-hidden="true"></span><span class="center-icon" aria-hidden="true"></span><span class="center-name-wrap"><span class="center-name">${escapeHTML(c.centro)}</span>${renderGenderSummaryPills(subCentro)}</span></span></td><td class="text-right col-total">${subCentro.total.toLocaleString('es-MX')}</td>${renderAgeCells(subCentro.edades)}</tr>`;
                if (mostrarFilaNivel) {
                    generosFilas.forEach(g => {
                        const totalGenCentro = subCentro[g.field] || 0;
                        htmlTabla += `<tr class="row-center-gender ${g.cls}${centroExpandido ? '' : ' is-collapsed'}" data-level-detail="${grupoNivel}" data-center-detail="${grupoCentro}"><td><span class="gender-branch-cell"><i class="b6-gender-dot ${g.dotCls}" aria-hidden="true"></i><span>${g.label} (centro)</span></span></td><td class="text-right">${totalGenCentro.toLocaleString('es-MX')}</td>${renderAgeCells(subCentro.edades, g.field)}</tr>`;
                    });
                }
            }
            const nextItem = listaMat[idx + 1];
            const isLastCareer = !nextItem || nextItem.nivelOriginal !== c.nivelOriginal || nextItem.centro !== c.centro;
            grupoCarrera++;
            htmlTabla += `<tr class="row-career row-career-expandable${expandirPorDefecto ? '' : ' is-collapsed'}${isLastCareer ? ' is-last-career' : ''}" data-level-detail="${grupoNivel}" data-center-detail="${grupoCentro}" data-career-group="${grupoCarrera}" tabindex="0" role="button" aria-expanded="false" aria-label="Desglosar género de ${escapeHTML(c.carrera || 'NA')}"><td><span class="career-cell"><span class="career-toggle" aria-hidden="true"></span><span class="career-icon" aria-hidden="true"></span><span class="career-name">${escapeHTML(c.carrera || 'NA')}</span></span></td><td class="text-right col-total">${c.filaTotal.toLocaleString('es-MX')}</td>${renderAgeCells(c.edades)}</tr>`;

            generosFilas.forEach((g, gIdx) => {
                const isLastGender = gIdx === generosFilas.length - 1;
                const totalGen = c[g.field] || 0;
                htmlTabla += `<tr class="row-gender-detail ${g.cls} is-collapsed${isLastCareer ? ' in-last-career' : ''}${isLastGender ? ' is-last-gender' : ''}" data-level-detail="${grupoNivel}" data-center-detail="${grupoCentro}" data-career-detail="${grupoCarrera}"><td><span class="gender-branch-cell"><i class="b6-gender-dot ${g.dotCls}" aria-hidden="true"></i><span>${g.label}</span></span></td><td class="text-right">${totalGen.toLocaleString('es-MX')}</td>${renderAgeCells(c.edades, g.field)}</tr>`;
            });
        });

        setSafeHTML(tbodyEdades, htmlTabla);

        if (tfootEdades) {
            const granTotal = sumarEdades(baseLista);
            const htmlTfootGeneros = generosFilas.map((g, gIdx) => {
                const isLastGender = gIdx === generosFilas.length - 1;
                const totalGen = granTotal[g.field] || 0;
                return `<tr class="row-total-gender ${g.cls}${isLastGender ? ' is-last-gender' : ''}"><td><span class="total-gender-cell"><i class="b6-gender-dot ${g.dotCls}" aria-hidden="true"></i> <span>${g.label}</span></span></td><td class="text-right">${totalGen.toLocaleString('es-MX')}</td>${renderAgeCells(granTotal.edades, g.field)}</tr>`;
            }).join('');
            setSafeHTML(tfootEdades, `<tr class="row-total-general" tabindex="0" role="button" aria-expanded="true" aria-label="Desglosar total general por género"><td><span class="level-header-cell"><span class="center-toggle" aria-hidden="true"></span><span class="level-name-wrap"><span>TOTAL GENERAL</span>${renderGenderSummaryPills(granTotal)}</span></span></td><td class="text-right col-total">${granTotal.total.toLocaleString('es-MX')}</td>${renderAgeCells(granTotal.edades)}</tr>${htmlTfootGeneros}`);

            const rowTotalGeneral = tfootEdades.querySelector('.row-total-general');
            const toggleTotalGeneral = () => {
                if (!rowTotalGeneral) return;
                const nextExpanded = rowTotalGeneral.getAttribute('aria-expanded') !== 'true';
                rowTotalGeneral.setAttribute('aria-expanded', String(nextExpanded));
                tfootEdades.querySelectorAll('.row-total-gender').forEach(gRow => {
                    gRow.classList.toggle('is-collapsed', !nextExpanded);
                });
            };
            if (rowTotalGeneral) {
                rowTotalGeneral.addEventListener('click', toggleTotalGeneral);
                rowTotalGeneral.addEventListener('keydown', event => {
                    if (event.key === 'Enter' || event.key === ' ') {
                        event.preventDefault();
                        toggleTotalGeneral();
                    }
                });
            }
        }

        const toggleNivelEdad = row => {
            const expanded = row.getAttribute('aria-expanded') === 'true';
            const nextExpanded = !expanded;
            row.setAttribute('aria-expanded', String(nextExpanded));
            const levelId = row.dataset.levelGroup;
            tbodyEdades.querySelectorAll(`.row-center[data-level-detail="${levelId}"]`).forEach(centerRow => {
                centerRow.classList.toggle('is-collapsed', !nextExpanded);
                const centerExpanded = centerRow.getAttribute('aria-expanded') === 'true';
                const centerId = centerRow.dataset.centerGroup;
                tbodyEdades.querySelectorAll(`.row-center-gender[data-center-detail="${centerId}"]`).forEach(cgRow => {
                    cgRow.classList.toggle('is-collapsed', !nextExpanded || !centerExpanded);
                });
                tbodyEdades.querySelectorAll(`.row-career[data-center-detail="${centerId}"]`).forEach(careerRow => {
                    careerRow.classList.toggle('is-collapsed', !nextExpanded || !centerExpanded);
                    const careerExpanded = careerRow.getAttribute('aria-expanded') === 'true';
                    const careerId = careerRow.dataset.careerGroup;
                    tbodyEdades.querySelectorAll(`.row-gender-detail[data-career-detail="${careerId}"]`).forEach(gRow => {
                        gRow.classList.toggle('is-collapsed', !nextExpanded || !centerExpanded || !careerExpanded);
                    });
                });
            });
        };

        const toggleCentroEdad = row => {
            const expanded = row.getAttribute('aria-expanded') === 'true';
            const nextExpanded = !expanded;
            row.setAttribute('aria-expanded', String(nextExpanded));
            const centerId = row.dataset.centerGroup;
            tbodyEdades.querySelectorAll(`.row-center-gender[data-center-detail="${centerId}"]`).forEach(cgRow => {
                cgRow.classList.toggle('is-collapsed', !nextExpanded);
            });
            tbodyEdades.querySelectorAll(`.row-career[data-center-detail="${centerId}"]`).forEach(careerRow => {
                careerRow.classList.toggle('is-collapsed', !nextExpanded);
                const careerExpanded = careerRow.getAttribute('aria-expanded') === 'true';
                const careerId = careerRow.dataset.careerGroup;
                tbodyEdades.querySelectorAll(`.row-gender-detail[data-career-detail="${careerId}"]`).forEach(gRow => {
                    gRow.classList.toggle('is-collapsed', !nextExpanded || !careerExpanded);
                });
            });
        };

        const toggleCarreraEdad = row => {
            const expanded = row.getAttribute('aria-expanded') === 'true';
            const nextExpanded = !expanded;
            row.setAttribute('aria-expanded', String(nextExpanded));
            tbodyEdades.querySelectorAll(`.row-gender-detail[data-career-detail="${row.dataset.careerGroup}"]`).forEach(gRow => {
                gRow.classList.toggle('is-collapsed', !nextExpanded);
            });
        };

        tbodyEdades.querySelectorAll('.row-level-expandable').forEach(row => {
            row.addEventListener('click', () => toggleNivelEdad(row));
            row.addEventListener('keydown', event => {
                if (event.key === 'Enter' || event.key === ' ') {
                    event.preventDefault();
                    toggleNivelEdad(row);
                }
            });
        });

        tbodyEdades.querySelectorAll('.row-center').forEach(row => {
            row.addEventListener('click', () => toggleCentroEdad(row));
            row.addEventListener('keydown', event => {
                if (event.key === 'Enter' || event.key === ' ') {
                    event.preventDefault();
                    toggleCentroEdad(row);
                }
            });
        });

        tbodyEdades.querySelectorAll('.row-career-expandable').forEach(row => {
            row.addEventListener('click', () => toggleCarreraEdad(row));
            row.addEventListener('keydown', event => {
                if (event.key === 'Enter' || event.key === ' ') {
                    event.preventDefault();
                    toggleCarreraEdad(row);
                }
            });
        });

        const expandAllEdad = document.getElementById('b1-edad-expand-all');
        const collapseAllEdad = document.getElementById('b1-edad-collapse-all');
        if (expandAllEdad) expandAllEdad.onclick = () => {
            tbodyEdades.querySelectorAll('.row-level-expandable, .row-center, .row-career-expandable').forEach(row => {
                row.setAttribute('aria-expanded', 'true');
                row.classList.remove('is-collapsed');
            });
            tbodyEdades.querySelectorAll('.row-center-gender, .row-gender-detail').forEach(row => row.classList.remove('is-collapsed'));
            if (tfootEdades) {
                const rowTotalGeneral = tfootEdades.querySelector('.row-total-general');
                if (rowTotalGeneral) rowTotalGeneral.setAttribute('aria-expanded', 'true');
                tfootEdades.querySelectorAll('.row-total-gender').forEach(row => row.classList.remove('is-collapsed'));
            }
        };
        if (collapseAllEdad) collapseAllEdad.onclick = () => {
            tbodyEdades.querySelectorAll('.row-level-expandable, .row-center, .row-career-expandable').forEach(row => {
                row.setAttribute('aria-expanded', 'false');
            });
            const selectorColapsar = mostrarFilaNivel
                ? '.row-center, .row-center-gender, .row-career, .row-gender-detail'
                : '.row-center-gender, .row-career, .row-gender-detail';
            tbodyEdades.querySelectorAll(selectorColapsar).forEach(row => row.classList.add('is-collapsed'));
            if (tfootEdades) {
                const rowTotalGeneral = tfootEdades.querySelector('.row-total-general');
                if (rowTotalGeneral) rowTotalGeneral.setAttribute('aria-expanded', 'false');
                tfootEdades.querySelectorAll('.row-total-gender').forEach(row => row.classList.add('is-collapsed'));
            }
        };
    };

    renderTablaEdades('', 'media');
    if (searchEdadMat) searchEdadMat.addEventListener('input', e => renderTablaEdades(e.target.value, grupoModalEdadActivo));
    modalEdadFilterButtons.forEach(btn => {
        btn.addEventListener('click', () => {
            modalEdadFilterButtons.forEach(b => b.classList.remove('active'));
            btn.classList.add('active');
            const nuevoGrupo = btn.getAttribute('data-group') || 'media';
            renderTablaEdades(searchEdadMat ? searchEdadMat.value : '', nuevoGrupo);
        });
    });
    if (botonAbrirModalEdades) {
        botonAbrirModalEdades.addEventListener('click', () => {
            const activeAgeBtn = document.querySelector('#ageFilter .segment-btn.active');
            const activeLevel = activeAgeBtn ? activeAgeBtn.getAttribute('data-level') : 'media';
            const targetGroup = validEdadGroups.includes(activeLevel) ? activeLevel : 'media';
            modalEdadFilterButtons.forEach(b => b.classList.toggle('active', b.getAttribute('data-group') === targetGroup));
            renderTablaEdades(searchEdadMat ? searchEdadMat.value : '', targetGroup);
        });
    }

    // 7c. Tabla Modal de Matrícula por Lugar de Procedencia, Centro Académico y Carrera
    const tablaProcedenciaEl = document.getElementById('tablaProcedencia');
    const theadProcedencia = tablaProcedenciaEl ? tablaProcedenciaEl.querySelector('thead') : null;
    const tbodyProcedencia = tablaProcedenciaEl ? tablaProcedenciaEl.querySelector('tbody') : null;
    const tfootProcedencia = tablaProcedenciaEl ? tablaProcedenciaEl.querySelector('tfoot') : null;
    const searchProcedenciaMat = document.getElementById('b1-procedencia-modal-search');
    const modalProcedenciaFilterButtons = document.querySelectorAll('#b1-procedencia-modal-filter .segment-btn');
    const modalProcedenciaCountEl = document.getElementById('b1-procedencia-modal-count');
    let grupoModalProcedenciaActivo = 'todos';
    const validProcedenciaGroups = ['todos', 'media', 'licenciatura', 'especialidades', 'especialidadesMedicas', 'maestria', 'doctorado'];

    const obtenerLugaresDeLista = (lista) => {
        const totalsMap = new Map();
        lista.forEach(item => {
            Object.entries(item.lugares || {}).forEach(([k, val]) => {
                if (!val || val.total <= 0) return;
                const meta = procedenciaLugaresMeta.get(k);
                if (!meta) return;
                if (!totalsMap.has(k)) {
                    totalsMap.set(k, { key: k, label: meta.label, isForeign: meta.isForeign, total: 0 });
                }
                totalsMap.get(k).total += val.total;
            });
        });
        return Array.from(totalsMap.values()).sort((a, b) => {
            if (a.key === 'agu') return -1;
            if (b.key === 'agu') return 1;
            if (a.isForeign !== b.isForeign) return a.isForeign ? 1 : -1;
            return b.total - a.total || a.label.localeCompare(b.label, 'es');
        });
    };

    const renderTablaProcedencia = (filtro = '', grupo = grupoModalProcedenciaActivo) => {
        if (!tbodyProcedencia) return;
        grupoModalProcedenciaActivo = validProcedenciaGroups.includes(grupo) ? grupo : 'todos';

        const baseLista = grupoModalProcedenciaActivo === 'todos'
            ? procedenciaPorCarrera
            : procedenciaPorCarrera.filter(c => c.nivelKey === grupoModalProcedenciaActivo);
        const lugaresCols = obtenerLugaresDeLista(baseLista);

        if (theadProcedencia) {
            const thLugares = lugaresCols.map(l => `<th class="text-right" title="${escapeHTML(l.label)}">${escapeHTML(l.label)}</th>`).join('');
            setSafeHTML(theadProcedencia, `<tr><th>NIVEL, CENTRO ACADÉMICO Y CARRERA</th><th class="text-right col-total">TOTAL</th>${thLugares}</tr>`);
        }

        const q = normalizarTextoMat(filtro.trim());
        const matchingLugarKeys = q
            ? lugaresCols.filter(l => normalizarTextoMat(l.label).includes(q)).map(l => l.key)
            : [];
        const listaMat = q
            ? baseLista.filter(c =>
                normalizarTextoMat(c.carrera).includes(q) ||
                normalizarTextoMat(c.centro).includes(q) ||
                normalizarTextoMat(c.nivelOriginal).includes(q) ||
                matchingLugarKeys.some(k => c.lugares[k] && c.lugares[k].total > 0))
            : baseLista;

        if (modalProcedenciaCountEl) {
            modalProcedenciaCountEl.innerText = `${listaMat.length} programas · ${lugaresCols.length} lugares`;
        }

        const totalCols = 2 + lugaresCols.length;
        if (listaMat.length === 0) {
            setSafeHTML(tbodyProcedencia, `<tr><td colspan="${totalCols}" style="text-align:center; padding: 28px; color: var(--text-secondary);">No se encontraron resultados que coincidan con "${escapeHTML(filtro.trim())}".</td></tr>`);
            if (tfootProcedencia) setSafeHTML(tfootProcedencia, '');
            return;
        }

        const expandirPorDefecto = Boolean(q);
        const sumarLugares = (items) => {
            const acc = { total: 0, mas: 0, fem: 0, x: 0, lugares: {} };
            lugaresCols.forEach(l => { acc.lugares[l.key] = { mas: 0, fem: 0, x: 0, total: 0 }; });
            items.forEach(item => {
                acc.total += item.filaTotal;
                acc.mas += item.mas;
                acc.fem += item.fem;
                acc.x += item.x;
                lugaresCols.forEach(l => {
                    const src = item.lugares[l.key] || { mas: 0, fem: 0, x: 0, total: 0 };
                    acc.lugares[l.key].mas += src.mas;
                    acc.lugares[l.key].fem += src.fem;
                    acc.lugares[l.key].x += src.x;
                    acc.lugares[l.key].total += src.total;
                });
            });
            return acc;
        };

        const renderLugarCells = (lugaresObj, field = 'total') => lugaresCols.map(l => {
            const cell = lugaresObj[l.key] || { mas: 0, fem: 0, x: 0, total: 0 };
            const val = cell[field] || 0;
            return `<td class="text-right">${val.toLocaleString('es-MX')}</td>`;
        }).join('');

        let htmlTabla = '';
        let nivelActual = '';
        let centroActual = '';
        let grupoNivel = -1;
        let grupoCentro = -1;
        let grupoCarrera = -1;
        const expandirNivelPorDefecto = expandirPorDefecto || grupoModalProcedenciaActivo !== 'todos';
        const mostrarFilaNivel = grupoModalProcedenciaActivo === 'todos';

        const generosFilas = [
            { field: 'mas', label: 'Hombres', cls: 'is-men', dotCls: 'is-men' },
            { field: 'fem', label: 'Mujeres', cls: 'is-women', dotCls: 'is-women' },
            { field: 'x', label: 'No binario (X)', cls: 'is-nb', dotCls: 'is-nb' }
        ];

        const renderGenderSummaryPills = (sub) => `<span class="table-gender-pills"><span class="table-gender-pill"><i class="b6-gender-dot is-men" aria-hidden="true"></i>${sub.mas.toLocaleString('es-MX')} H</span><span class="table-gender-pill"><i class="b6-gender-dot is-women" aria-hidden="true"></i>${sub.fem.toLocaleString('es-MX')} M</span><span class="table-gender-pill"><i class="b6-gender-dot is-nb" aria-hidden="true"></i>${sub.x.toLocaleString('es-MX')} NB</span></span>`;

        listaMat.forEach((c, idx) => {
            if (c.nivelOriginal !== nivelActual) {
                nivelActual = c.nivelOriginal;
                centroActual = '';
                grupoNivel++;
                if (mostrarFilaNivel) {
                    const itemsNivel = listaMat.filter(item => item.nivelOriginal === nivelActual);
                    const subNivel = sumarLugares(itemsNivel);
                    htmlTabla += `<tr class="row-level row-level-expandable" data-level-group="${grupoNivel}" tabindex="0" role="button" aria-expanded="${expandirNivelPorDefecto ? 'true' : 'false'}" aria-label="Desglosar centros de ${escapeHTML(nivelActual)}"><td><span class="level-header-cell"><span class="center-toggle" aria-hidden="true"></span><span class="level-name-wrap"><span>${escapeHTML(nivelActual.toUpperCase())}</span>${renderGenderSummaryPills(subNivel)}</span></span></td><td class="text-right col-total">${subNivel.total.toLocaleString('es-MX')}</td>${renderLugarCells(subNivel.lugares)}</tr>`;
                }
            }
            if (c.centro !== centroActual) {
                centroActual = c.centro;
                grupoCentro++;
                const itemsCentro = listaMat.filter(item => item.nivelOriginal === c.nivelOriginal && item.centro === c.centro);
                const subCentro = sumarLugares(itemsCentro);
                const centroOculto = !expandirNivelPorDefecto;
                const centroExpandido = expandirPorDefecto;
                htmlTabla += `<tr class="row-center${centroOculto ? ' is-collapsed' : ''}" data-level-detail="${grupoNivel}" data-center-group="${grupoCentro}" tabindex="0" role="button" aria-expanded="${centroExpandido ? 'true' : 'false'}" aria-label="Desglosar procedencia por carrera de ${escapeHTML(c.centro)}"><td><span class="center-cell"><span class="center-toggle" aria-hidden="true"></span><span class="center-icon" aria-hidden="true"></span><span class="center-name-wrap"><span class="center-name">${escapeHTML(c.centro)}</span>${renderGenderSummaryPills(subCentro)}</span></span></td><td class="text-right col-total">${subCentro.total.toLocaleString('es-MX')}</td>${renderLugarCells(subCentro.lugares)}</tr>`;
                if (mostrarFilaNivel) {
                    generosFilas.forEach(g => {
                        const totalGenCentro = subCentro[g.field] || 0;
                        htmlTabla += `<tr class="row-center-gender ${g.cls}${centroExpandido ? '' : ' is-collapsed'}" data-level-detail="${grupoNivel}" data-center-detail="${grupoCentro}"><td><span class="gender-branch-cell"><i class="b6-gender-dot ${g.dotCls}" aria-hidden="true"></i><span>${g.label} (centro)</span></span></td><td class="text-right">${totalGenCentro.toLocaleString('es-MX')}</td>${renderLugarCells(subCentro.lugares, g.field)}</tr>`;
                    });
                }
            }
            const nextItem = listaMat[idx + 1];
            const isLastCareer = !nextItem || nextItem.nivelOriginal !== c.nivelOriginal || nextItem.centro !== c.centro;
            grupoCarrera++;
            htmlTabla += `<tr class="row-career row-career-expandable${expandirPorDefecto ? '' : ' is-collapsed'}${isLastCareer ? ' is-last-career' : ''}" data-level-detail="${grupoNivel}" data-center-detail="${grupoCentro}" data-career-group="${grupoCarrera}" tabindex="0" role="button" aria-expanded="false" aria-label="Desglosar género de ${escapeHTML(c.carrera || 'NA')}"><td><span class="career-cell"><span class="career-toggle" aria-hidden="true"></span><span class="career-icon" aria-hidden="true"></span><span class="career-name">${escapeHTML(c.carrera || 'NA')}</span></span></td><td class="text-right col-total">${c.filaTotal.toLocaleString('es-MX')}</td>${renderLugarCells(c.lugares)}</tr>`;

            generosFilas.forEach((g, gIdx) => {
                const isLastGender = gIdx === generosFilas.length - 1;
                const totalGen = c[g.field] || 0;
                htmlTabla += `<tr class="row-gender-detail ${g.cls} is-collapsed${isLastCareer ? ' in-last-career' : ''}${isLastGender ? ' is-last-gender' : ''}" data-level-detail="${grupoNivel}" data-center-detail="${grupoCentro}" data-career-detail="${grupoCarrera}"><td><span class="gender-branch-cell"><i class="b6-gender-dot ${g.dotCls}" aria-hidden="true"></i><span>${g.label}</span></span></td><td class="text-right">${totalGen.toLocaleString('es-MX')}</td>${renderLugarCells(c.lugares, g.field)}</tr>`;
            });
        });

        setSafeHTML(tbodyProcedencia, htmlTabla);

        if (tfootProcedencia) {
            const granTotal = sumarLugares(baseLista);
            const htmlTfootGeneros = generosFilas.map((g, gIdx) => {
                const isLastGender = gIdx === generosFilas.length - 1;
                const totalGen = granTotal[g.field] || 0;
                return `<tr class="row-total-gender ${g.cls}${isLastGender ? ' is-last-gender' : ''}"><td><span class="total-gender-cell"><i class="b6-gender-dot ${g.dotCls}" aria-hidden="true"></i> <span>${g.label}</span></span></td><td class="text-right">${totalGen.toLocaleString('es-MX')}</td>${renderLugarCells(granTotal.lugares, g.field)}</tr>`;
            }).join('');
            setSafeHTML(tfootProcedencia, `<tr class="row-total-general" tabindex="0" role="button" aria-expanded="true" aria-label="Desglosar total general por género"><td><span class="level-header-cell"><span class="center-toggle" aria-hidden="true"></span><span class="level-name-wrap"><span>TOTAL GENERAL</span>${renderGenderSummaryPills(granTotal)}</span></span></td><td class="text-right col-total">${granTotal.total.toLocaleString('es-MX')}</td>${renderLugarCells(granTotal.lugares)}</tr>${htmlTfootGeneros}`);

            const rowTotalGeneral = tfootProcedencia.querySelector('.row-total-general');
            const toggleTotalGeneral = () => {
                if (!rowTotalGeneral) return;
                const nextExpanded = rowTotalGeneral.getAttribute('aria-expanded') !== 'true';
                rowTotalGeneral.setAttribute('aria-expanded', String(nextExpanded));
                tfootProcedencia.querySelectorAll('.row-total-gender').forEach(gRow => {
                    gRow.classList.toggle('is-collapsed', !nextExpanded);
                });
            };
            if (rowTotalGeneral) {
                rowTotalGeneral.addEventListener('click', toggleTotalGeneral);
                rowTotalGeneral.addEventListener('keydown', event => {
                    if (event.key === 'Enter' || event.key === ' ') {
                        event.preventDefault();
                        toggleTotalGeneral();
                    }
                });
            }
        }

        const toggleNivelProc = row => {
            const expanded = row.getAttribute('aria-expanded') === 'true';
            const nextExpanded = !expanded;
            row.setAttribute('aria-expanded', String(nextExpanded));
            const levelId = row.dataset.levelGroup;
            tbodyProcedencia.querySelectorAll(`.row-center[data-level-detail="${levelId}"]`).forEach(centerRow => {
                centerRow.classList.toggle('is-collapsed', !nextExpanded);
                const centerExpanded = centerRow.getAttribute('aria-expanded') === 'true';
                const centerId = centerRow.dataset.centerGroup;
                tbodyProcedencia.querySelectorAll(`.row-center-gender[data-center-detail="${centerId}"]`).forEach(cgRow => {
                    cgRow.classList.toggle('is-collapsed', !nextExpanded || !centerExpanded);
                });
                tbodyProcedencia.querySelectorAll(`.row-career[data-center-detail="${centerId}"]`).forEach(careerRow => {
                    careerRow.classList.toggle('is-collapsed', !nextExpanded || !centerExpanded);
                    const careerExpanded = careerRow.getAttribute('aria-expanded') === 'true';
                    const careerId = careerRow.dataset.careerGroup;
                    tbodyProcedencia.querySelectorAll(`.row-gender-detail[data-career-detail="${careerId}"]`).forEach(gRow => {
                        gRow.classList.toggle('is-collapsed', !nextExpanded || !centerExpanded || !careerExpanded);
                    });
                });
            });
        };

        const toggleCentroProc = row => {
            const expanded = row.getAttribute('aria-expanded') === 'true';
            const nextExpanded = !expanded;
            row.setAttribute('aria-expanded', String(nextExpanded));
            const centerId = row.dataset.centerGroup;
            tbodyProcedencia.querySelectorAll(`.row-center-gender[data-center-detail="${centerId}"]`).forEach(cgRow => {
                cgRow.classList.toggle('is-collapsed', !nextExpanded);
            });
            tbodyProcedencia.querySelectorAll(`.row-career[data-center-detail="${centerId}"]`).forEach(careerRow => {
                careerRow.classList.toggle('is-collapsed', !nextExpanded);
                const careerExpanded = careerRow.getAttribute('aria-expanded') === 'true';
                const careerId = careerRow.dataset.careerGroup;
                tbodyProcedencia.querySelectorAll(`.row-gender-detail[data-career-detail="${careerId}"]`).forEach(gRow => {
                    gRow.classList.toggle('is-collapsed', !nextExpanded || !careerExpanded);
                });
            });
        };

        const toggleCarreraProc = row => {
            const expanded = row.getAttribute('aria-expanded') === 'true';
            const nextExpanded = !expanded;
            row.setAttribute('aria-expanded', String(nextExpanded));
            tbodyProcedencia.querySelectorAll(`.row-gender-detail[data-career-detail="${row.dataset.careerGroup}"]`).forEach(gRow => {
                gRow.classList.toggle('is-collapsed', !nextExpanded);
            });
        };

        tbodyProcedencia.querySelectorAll('.row-level-expandable').forEach(row => {
            row.addEventListener('click', () => toggleNivelProc(row));
            row.addEventListener('keydown', event => {
                if (event.key === 'Enter' || event.key === ' ') {
                    event.preventDefault();
                    toggleNivelProc(row);
                }
            });
        });

        tbodyProcedencia.querySelectorAll('.row-center').forEach(row => {
            row.addEventListener('click', () => toggleCentroProc(row));
            row.addEventListener('keydown', event => {
                if (event.key === 'Enter' || event.key === ' ') {
                    event.preventDefault();
                    toggleCentroProc(row);
                }
            });
        });

        tbodyProcedencia.querySelectorAll('.row-career-expandable').forEach(row => {
            row.addEventListener('click', () => toggleCarreraProc(row));
            row.addEventListener('keydown', event => {
                if (event.key === 'Enter' || event.key === ' ') {
                    event.preventDefault();
                    toggleCarreraProc(row);
                }
            });
        });

        const expandAllProc = document.getElementById('b1-procedencia-expand-all');
        const collapseAllProc = document.getElementById('b1-procedencia-collapse-all');
        if (expandAllProc) expandAllProc.onclick = () => {
            tbodyProcedencia.querySelectorAll('.row-level-expandable, .row-center, .row-career-expandable').forEach(row => {
                row.setAttribute('aria-expanded', 'true');
                row.classList.remove('is-collapsed');
            });
            tbodyProcedencia.querySelectorAll('.row-center-gender, .row-gender-detail').forEach(row => row.classList.remove('is-collapsed'));
            if (tfootProcedencia) {
                const rowTotalGeneral = tfootProcedencia.querySelector('.row-total-general');
                if (rowTotalGeneral) rowTotalGeneral.setAttribute('aria-expanded', 'true');
                tfootProcedencia.querySelectorAll('.row-total-gender').forEach(row => row.classList.remove('is-collapsed'));
            }
        };
        if (collapseAllProc) collapseAllProc.onclick = () => {
            tbodyProcedencia.querySelectorAll('.row-level-expandable, .row-center, .row-career-expandable').forEach(row => {
                row.setAttribute('aria-expanded', 'false');
            });
            const selectorColapsar = mostrarFilaNivel
                ? '.row-center, .row-center-gender, .row-career, .row-gender-detail'
                : '.row-center-gender, .row-career, .row-gender-detail';
            tbodyProcedencia.querySelectorAll(selectorColapsar).forEach(row => row.classList.add('is-collapsed'));
            if (tfootProcedencia) {
                const rowTotalGeneral = tfootProcedencia.querySelector('.row-total-general');
                if (rowTotalGeneral) rowTotalGeneral.setAttribute('aria-expanded', 'false');
                tfootProcedencia.querySelectorAll('.row-total-gender').forEach(row => row.classList.add('is-collapsed'));
            }
        };
    };

    renderTablaProcedencia('', 'todos');
    if (searchProcedenciaMat) searchProcedenciaMat.addEventListener('input', e => renderTablaProcedencia(e.target.value, grupoModalProcedenciaActivo));
    modalProcedenciaFilterButtons.forEach(btn => {
        btn.addEventListener('click', () => {
            modalProcedenciaFilterButtons.forEach(b => b.classList.remove('active'));
            btn.classList.add('active');
            const nuevoGrupo = btn.getAttribute('data-group') || 'todos';
            renderTablaProcedencia(searchProcedenciaMat ? searchProcedenciaMat.value : '', nuevoGrupo);
        });
    });
    if (botonAbrirModalProcedencia) {
        botonAbrirModalProcedencia.addEventListener('click', () => {
            const activeResBtn = document.querySelector('#residenceFilter .segment-btn.active');
            const activeLevel = activeResBtn ? activeResBtn.getAttribute('data-level') : 'total';
            const targetGroup = activeLevel === 'total' ? 'todos' : (validProcedenciaGroups.includes(activeLevel) ? activeLevel : 'todos');
            modalProcedenciaFilterButtons.forEach(b => b.classList.toggle('active', b.getAttribute('data-group') === targetGroup));
            renderTablaProcedencia(searchProcedenciaMat ? searchProcedenciaMat.value : '', targetGroup);
        });
    }

    // 8. Tarjeta Lugar de Procedencia (Mapa de México)
    const residenceMap = document.getElementById('mexicoResidenceMap');
    const residenceTooltip = document.getElementById('residenceMapTooltip');
    const residenceSpotlight = document.getElementById('residenceSpotlight');
    const residenceRankingList = document.getElementById('residenceRankingList');
    const residenceToggleAll = document.getElementById('residenceToggleAll');
    const residenceForeignCard = document.getElementById('residenceForeignCard');
    const residenceTotalSummary = document.getElementById('residenceTotalSummary');
    const residenceLocalPct = document.getElementById('residenceLocalPct');
    const residenceOutsidePct = document.getElementById('residenceOutsidePct');
    const residenceFilterButtons = document.querySelectorAll('#residenceFilter .segment-btn');

    let residenceLevelActivo = 'total';
    let residenceSelectedState = 'agu';
    let residenceShowAllStates = false;

    const getResidenceTier = (count, maxCount) => {
        if (!count || count <= 0 || !maxCount || maxCount <= 0) return 0;
        const ratio = Math.log1p(count) / Math.log1p(maxCount);
        if (ratio > 0.85) return 5;
        if (ratio > 0.65) return 4;
        if (ratio > 0.45) return 3;
        if (ratio > 0.25) return 2;
        return 1;
    };

    const renderResidenceSpotlight = (bucket, stateId) => {
        if (!residenceSpotlight) return;
        const info = bucket.states[stateId] || { id: stateId, name: MX_STATES_META[stateId] || stateId, mas: 0, fem: 0, x: 0, total: 0 };
        const pct = bucket.total > 0 ? ((info.total / bucket.total) * 100).toFixed(1) : '0.0';
        const isDefaultTop = stateId === 'agu';
        const kicker = isDefaultTop ? 'Entidad principal' : 'Entidad seleccionada';

        setSafeHTML(residenceSpotlight, `
            <div class="residence-spotlight-top">
                <span class="residence-spotlight-kicker">${kicker}</span>
                <span class="residence-spotlight-pct">${pct}% del total</span>
            </div>
            <div class="residence-spotlight-main">
                <span class="residence-spotlight-name">${escapeHTML(info.name)}</span>
                <strong class="residence-spotlight-total">${info.total.toLocaleString('es-MX')}</strong>
            </div>
            <div class="residence-spotlight-genders">
                <span><i class="b6-gender-dot is-men" aria-hidden="true"></i> ${info.mas.toLocaleString('es-MX')} H</span>
                <span><i class="b6-gender-dot is-women" aria-hidden="true"></i> ${info.fem.toLocaleString('es-MX')} M</span>
                <span><i class="b6-gender-dot is-nb" aria-hidden="true"></i> ${info.x.toLocaleString('es-MX')} NB</span>
            </div>
        `);
    };

    const renderResidenceMap = (levelKey = residenceLevelActivo) => {
        residenceLevelActivo = levelKey;
        const bucket = residenceDataByLevel[levelKey] || residenceDataByLevel.total;
        const statesList = Object.values(bucket.states).sort((a, b) => b.total - a.total || a.name.localeCompare(b.name, 'es'));
        const foreignList = Object.values(bucket.foreign).sort((a, b) => b.total - a.total || a.name.localeCompare(b.name, 'es'));
        const maxStateCount = statesList.length > 0 ? statesList[0].total : 0;

        if (!bucket.states[residenceSelectedState] && statesList.length > 0) {
            residenceSelectedState = statesList[0].id;
        }

        if (residenceMap) {
            let selectedPathEl = null;
            residenceMap.querySelectorAll('.mx-state').forEach(pathEl => {
                const stId = pathEl.getAttribute('data-state');
                const stName = pathEl.getAttribute('data-name') || MX_STATES_META[stId] || stId;
                const stData = bucket.states[stId];
                const count = stData ? stData.total : 0;
                const tier = getResidenceTier(count, maxStateCount);
                const isSelected = stId === residenceSelectedState;

                for (let t = 0; t <= 5; t++) pathEl.classList.remove(`is-tier-${t}`);
                pathEl.classList.add(`is-tier-${tier}`);
                pathEl.classList.toggle('is-selected', isSelected);
                pathEl.setAttribute('aria-label', `${stName}: ${count.toLocaleString('es-MX')} estudiantes`);
                if (isSelected) selectedPathEl = pathEl;
            });
            if (selectedPathEl && residenceMap.lastElementChild !== selectedPathEl) {
                residenceMap.appendChild(selectedPathEl);
            }
        }

        renderResidenceSpotlight(bucket, residenceSelectedState);

        if (residenceRankingList) {
            residenceRankingList.classList.toggle('is-expanded', residenceShowAllStates);
            if (statesList.length === 0) {
                setSafeHTML(residenceRankingList, '<div style="font-size:12.5px; color:var(--text-secondary); padding:8px 0;">Sin datos de procedencia registrados en este nivel.</div>');
                if (residenceToggleAll) residenceToggleAll.hidden = true;
            } else {
                const visibleStates = residenceShowAllStates ? statesList : statesList.slice(0, 6);
                const htmlRank = visibleStates.map(st => {
                    const pctTotal = bucket.total > 0 ? ((st.total / bucket.total) * 100).toFixed(1) : '0.0';
                    const barWidth = maxStateCount > 0 ? Math.max((Math.log1p(st.total) / Math.log1p(maxStateCount)) * 100, 4).toFixed(1) : '0';
                    const isSel = st.id === residenceSelectedState;
                    return `<div class="residence-rank-item${isSel ? ' is-selected' : ''}" data-state-id="${st.id}" tabindex="0" role="button" aria-label="${escapeHTML(st.name)}: ${st.total.toLocaleString('es-MX')} estudiantes (${pctTotal}%)">
                        <div class="residence-rank-row">
                            <span class="residence-rank-name">${escapeHTML(st.name)}</span>
                            <span class="residence-rank-val">${st.total.toLocaleString('es-MX')} (${pctTotal}%)</span>
                        </div>
                        <div class="residence-rank-bar"><div class="residence-rank-fill" style="width:${barWidth}%"></div></div>
                    </div>`;
                }).join('');
                setSafeHTML(residenceRankingList, htmlRank);

                residenceRankingList.querySelectorAll('.residence-rank-item').forEach(item => {
                    const selectItem = () => {
                        residenceSelectedState = item.getAttribute('data-state-id');
                        renderResidenceMap(residenceLevelActivo);
                    };
                    item.addEventListener('click', selectItem);
                    item.addEventListener('keydown', e => {
                        if (e.key === 'Enter' || e.key === ' ') {
                            e.preventDefault();
                            selectItem();
                        }
                    });
                });

                if (residenceToggleAll) {
                    if (statesList.length > 6) {
                        residenceToggleAll.hidden = false;
                        residenceToggleAll.textContent = residenceShowAllStates ? 'Ver top 6' : `Ver todas (${statesList.length})`;
                    } else {
                        residenceToggleAll.hidden = true;
                    }
                }
            }
        }

        if (residenceForeignCard) {
            if (foreignList.length > 0) {
                residenceForeignCard.hidden = false;
                const usaMapImg = `<img src="./../../assets/img/us.svg" alt="Mapa de Estados Unidos" class="residence-usa-svg" loading="lazy">`;
                const globeSvg = `<svg width="22" height="22" viewBox="0 0 512 512" fill="currentColor" aria-hidden="true">
                    <path d="M57.7 193l9.4 16.4c8.3 14.5 21.9 25.2 38 29.8L163 255.7c17.2 4.9 29 20.6 29 38.5l0 39.9c0 11 6.2 21 16 25.9s16 14.9 16 25.9l0 39c0 15.6 14.9 26.9 29.9 22.6c16.1-4.6 28.6-17.5 32.7-33.8l2.8-11.2c4.2-16.9 15.2-31.4 30.3-40l8.1-4.6c15-8.5 24.2-24.5 24.2-41.7l0-8.3c0-12.7-5.1-24.9-14.1-33.9l-3.9-3.9c-9-9-21.2-14.1-33.9-14.1L257 256c-11.1 0-22.1-2.9-31.8-8.4l-34.5-19.7c-4.3-2.5-7.6-6.5-9.2-11.2c-3.2-9.6 1.1-20 10.2-24.5l5.9-3c6.6-3.3 14.3-3.9 21.3-1.5l23.2 7.7c8.2 2.7 17.2-.4 21.9-7.5c4.7-7 4.2-16.3-1.2-22.8l-13.6-16.3c-10-12-9.9-29.5 .3-41.3l15.7-18.3c8.8-10.3 10.2-25 3.5-36.7l-2.4-4.2c-3.5-.2-6.9-.3-10.4-.3C163.1 48 84.4 108.9 57.7 193zM464 256c0-36.8-9.6-71.4-26.4-101.5L412 164.8c-15.7 6.3-23.8 23.8-18.5 39.8l16.9 50.7c3.5 10.4 12 18.3 22.6 20.9l29.1 7.3c1.2-9 1.8-18.2 1.8-27.5zM0 256a256 256 0 1 1 512 0A256 256 0 1 1 0 256z" />
                </svg>`;
                const itemsHtml = foreignList.map(f => {
                    const pct = bucket.total > 0 ? ((f.total / bucket.total) * 100).toFixed(1) : '0.0';
                    const isUsa = f.key === 'estados unidos' || f.key.includes('estados unidos') || f.key === 'usa' || f.key === 'ee uu';
                    const metaHtml = `${f.mas.toLocaleString('es-MX')} H · ${f.fem.toLocaleString('es-MX')} M · ${f.x.toLocaleString('es-MX')} NB`;
                    if (isUsa) {
                        return `<div class="residence-foreign-card is-usa">
                            <div class="residence-foreign-visual is-usa-map">${usaMapImg}</div>
                            <div class="residence-foreign-body">
                                <span class="residence-foreign-title">${escapeHTML(f.name)}</span>
                                <strong class="residence-foreign-stat">${f.total.toLocaleString('es-MX')} (${pct}%)</strong>
                                <div class="residence-foreign-meta">${metaHtml}</div>
                            </div>
                        </div>`;
                    }
                    return `<div class="residence-foreign-card is-other">
                        <div class="residence-foreign-visual is-globe-badge">${globeSvg}</div>
                        <div class="residence-foreign-body">
                            <div class="residence-foreign-header-row">
                                <span class="residence-foreign-title">${escapeHTML(f.name)}</span>
                                <strong class="residence-foreign-stat-inline">${f.total.toLocaleString('es-MX')} (${pct}%)</strong>
                            </div>
                            <div class="residence-foreign-meta">${metaHtml}</div>
                        </div>
                    </div>`;
                }).join('');
                setSafeHTML(residenceForeignCard, itemsHtml);
            } else {
                residenceForeignCard.hidden = true;
            }
        }

        if (residenceTotalSummary) {
            const numEstados = statesList.length;
            const hasForeign = foreignList.length > 0;
            const partesLugar = [];
            if (numEstados > 0) partesLugar.push(`${numEstados} ${numEstados === 1 ? 'estado' : 'estados'}`);
            if (hasForeign) partesLugar.push('el extranjero');
            const lugarTexto = partesLugar.length > 0 ? partesLugar.join(' y ') : '0 estados';
            residenceTotalSummary.innerText = `${bucket.total.toLocaleString('es-MX')} estudiantes en ${lugarTexto}`;
        }

        const agsTotal = bucket.states.agu ? bucket.states.agu.total : 0;
        const outsideTotal = Math.max(0, bucket.total - agsTotal);
        const localPct = bucket.total > 0 ? ((agsTotal / bucket.total) * 100).toFixed(1) : '0.0';
        const outsidePct = bucket.total > 0 ? ((outsideTotal / bucket.total) * 100).toFixed(1) : '0.0';

        if (residenceLocalPct) {
            residenceLocalPct.innerText = `${localPct}%`;
        }

        if (residenceOutsidePct) {
            residenceOutsidePct.innerText = `${outsidePct}%`;
        }
    };

    if (residenceMap) {
        const positionTooltip = (event, pathEl) => {
            if (!residenceTooltip) return;
            const stId = pathEl.getAttribute('data-state');
            const stName = pathEl.getAttribute('data-name') || MX_STATES_META[stId] || stId;
            const bucket = residenceDataByLevel[residenceLevelActivo] || residenceDataByLevel.total;
            const stData = bucket.states[stId] || { total: 0, mas: 0, fem: 0, x: 0 };
            const pct = bucket.total > 0 ? ((stData.total / bucket.total) * 100).toFixed(1) : '0.0';

            setSafeHTML(residenceTooltip, `
                <strong>${escapeHTML(stName)}</strong>
                <span>${stData.total.toLocaleString('es-MX')} estudiantes (${pct}%)</span>
                <span>${stData.mas.toLocaleString('es-MX')} H · ${stData.fem.toLocaleString('es-MX')} M · ${stData.x.toLocaleString('es-MX')} NB</span>
            `);

            const canvasRect = residenceMap.parentElement.getBoundingClientRect();
            let leftPx;
            let topPx;
            if (event && typeof event.clientX === 'number') {
                leftPx = event.clientX - canvasRect.left;
                topPx = event.clientY - canvasRect.top;
            } else {
                const pathRect = pathEl.getBoundingClientRect();
                leftPx = pathRect.left + pathRect.width / 2 - canvasRect.left;
                topPx = pathRect.top - canvasRect.top;
            }
            residenceTooltip.style.left = `${Math.max(80, Math.min(canvasRect.width - 80, leftPx))}px`;
            residenceTooltip.style.top = `${Math.max(48, topPx)}px`;
            residenceTooltip.hidden = false;
        };

        residenceMap.querySelectorAll('.mx-state').forEach(pathEl => {
            pathEl.addEventListener('mouseenter', e => positionTooltip(e, pathEl));
            pathEl.addEventListener('mousemove', e => positionTooltip(e, pathEl));
            pathEl.addEventListener('mouseleave', () => {
                if (residenceTooltip) residenceTooltip.hidden = true;
            });
            pathEl.addEventListener('focus', () => positionTooltip(null, pathEl));
            pathEl.addEventListener('blur', () => {
                if (residenceTooltip) residenceTooltip.hidden = true;
            });
            pathEl.addEventListener('click', () => {
                residenceSelectedState = pathEl.getAttribute('data-state');
                renderResidenceMap(residenceLevelActivo);
            });
            pathEl.addEventListener('keydown', e => {
                if (e.key === 'Enter' || e.key === ' ') {
                    e.preventDefault();
                    residenceSelectedState = pathEl.getAttribute('data-state');
                    renderResidenceMap(residenceLevelActivo);
                }
            });
        });
    }

    if (residenceToggleAll) {
        residenceToggleAll.addEventListener('click', () => {
            residenceShowAllStates = !residenceShowAllStates;
            renderResidenceMap(residenceLevelActivo);
        });
    }

    residenceFilterButtons.forEach(btn => {
        btn.addEventListener('click', () => {
            residenceFilterButtons.forEach(b => b.classList.remove('active'));
            btn.classList.add('active');
            residenceShowAllStates = false;
            renderResidenceMap(btn.getAttribute('data-level') || 'total');
        });
    });

    renderResidenceMap('total');
    })
    .catch(error => {
    console.error('Detalle del error en Bloque 01:', error);
    });
});

// =========================================================================
// AUTOMATIZACIÓN BLOQUE 02: OFERTA EDUCATIVA
// =========================================================================
document.addEventListener('DOMContentLoaded', () => {
fetchSheetData('02_Oferta_Educativa').then(data => {
    
    let textosInterfase = {};
    let datosNiveles = [];
    
    for (let i = 0; i < data.length; i++) {
        const row = data[i];
        if (!row || row.length === 0) continue;

        // Mapeo Textos Naranjas (Col G, H, I, J -> Índices 6, 7, 8, 9)
        const keyTexto = (row[6] || '').trim();
        if (keyTexto) {
        textosInterfase[keyTexto] = { 
            h: (row[7] || '').trim(), 
            i: (row[8] || '').trim(), 
            j: (row[9] || '').trim() 
        };
        }

        // Mapeo Números (Col A, B, C -> Índices 0, 1, 2)
        const nivel = (row[0] || '').trim();
        if (nivel && nivel !== 'Nivel') {
        const prog = cleanNum(row[1]);
        const lug = cleanNum(row[2]);
        datosNiveles.push({ nivel, prog, lug });
        }
    }

    // ================= ACTUALIZACIÓN DEL HTML =================
    const b2 = document.getElementById('bloque-02');
    if (!b2) return;

    // Nota del gráfico (Hoja 02_Oferta_Educativa, celda H6)
    const notaGrafico = data[5]?.[7]?.trim();
    const pieGrafico = document.getElementById('b2-chart-footnote');
    if (notaGrafico && pieGrafico) {
        const notaLimpia = notaGrafico.replace(/^\*Nota:\s*\*/i, '').trim();
        pieGrafico.replaceChildren();
        const etiquetaNota = document.createElement('strong');
        etiquetaNota.textContent = 'Nota: ';
        pieGrafico.append(etiquetaNota, document.createTextNode(notaLimpia));
        pieGrafico.hidden = false;
    }

    // 1. Textos Generales
    if (textosInterfase['PRIMERA LÍNEA']) {
        const b2Tag = document.getElementById('b2-tag-text') || b2.querySelector('.block-tag');
        if (b2Tag) b2Tag.innerText = textosInterfase['PRIMERA LÍNEA'].h;
    }
    if (textosInterfase['LÍNEA PRINCIPAL']) b2.querySelector('.block-title').innerText = textosInterfase['LÍNEA PRINCIPAL'].h;
    if (textosInterfase['INTRODUCCIÓN']) {
        setSafeHTML(b2.querySelector('.block-lead'), `${textosInterfase['INTRODUCCIÓN'].h} <strong>${textosInterfase['INTRODUCCIÓN'].i}</strong>, ${textosInterfase['INTRODUCCIÓN'].j}`);
    }

    // 2. Links / Botones de acción
    const links = b2.querySelectorAll('.block-action-link');
    if (textosInterfase['LINK 1'] && links.length > 0) {
        setSafeHTML(links[0], `${textosInterfase['LINK 1'].h} &#8599;`);
        links[0].href = safeUrl(textosInterfase['LINK 1'].i);
    }
    if (textosInterfase['LINK 2'] && links.length > 1) {
        setSafeHTML(links[1], `${textosInterfase['LINK 2'].h} &#8599;`);
        links[1].href = safeUrl(textosInterfase['LINK 2'].i);
    }

    // 3. Programas y Lugares Ofertados (Usando document para abarcar toda la sección)
    const numProgramas = document.querySelectorAll('.offer-box .program-num');
    const numLugares = document.querySelectorAll('.bar-chart-container .bar-value-label');
    const barras = document.querySelectorAll('.bar-chart-container .bar-column');

    const maxLugares = Math.max(...datosNiveles.map(d => d.lug));

    datosNiveles.forEach((dato, index) => {
        if (numProgramas[index]) animarDato(numProgramas[index], dato.prog);
        if (numLugares[index]) animarDato(numLugares[index], dato.lug);
        
        if (barras[index]) {
        const porcentaje = maxLugares > 0 ? (dato.lug / maxLugares) * 100 : 0;
        barras[index].setAttribute('data-height', porcentaje + '%');
        barras[index].style.height = porcentaje + '%';
        }
    });

    })
    .catch(error => {
    console.error('Detalle del error en Bloque 02:', error);
    });
});

// =========================================================================
// AUTOMATIZACIÓN BLOQUE 03: CALIDAD Y RECONOCIMIENTO
// =========================================================================
document.addEventListener('DOMContentLoaded', () => {
fetchSheetData('03_Acreditaciones').then(data => {
    
    let textosInterfase = {};
    let filasAcreditaciones = [];
    let carrerasEgel = [];

    for (let i = 0; i < data.length; i++) {
        const row = data[i];
        if (!row || row.length === 0) continue;

        const keyTexto = (row[6] || '').trim();
        if (keyTexto) {
            // Limitar de la columna H (7) a la M (12) para no mezclar la tabla EGEL (N:T)
            const textoCompleto = row.slice(7, 13).filter(t => t && t.trim() !== '').join(' ');
            textosInterfase[keyTexto] = textoCompleto;
        }

        const nivel = (row[0] || '').trim();
        if (nivel && !/^Nivel\s+Acad/i.test(nivel)) {
            if (/^Nivel\s+Acad[eé]mico\s+/i.test(nivel)) {
                const nivelLimpio = nivel.replace(/^Nivel\s+Acad[eé]mico\s+/i, '').trim();
                const tipoLimpio = (row[1] || '').replace(/^Tipo\s+de\s+Reconocimiento\s+/i, '').trim();
                const ultNum = (v) => {
                    const m = String(v || '').match(/\d+/g);
                    return m ? parseInt(m[m.length - 1], 10) : 0;
                };
                if (nivelLimpio) {
                    filasAcreditaciones.push({
                        nivel: nivelLimpio,
                        tipo: tipoLimpio,
                        total: ultNum(row[2]),
                        ofertables: ultNum(row[3]),
                        acreditados: ultNum(row[4])
                    });
                }
            } else {
                filasAcreditaciones.push({
                    nivel,
                    tipo: (row[1] || '').trim(),
                    total: cleanNum(row[2]),
                    ofertables: cleanNum(row[3]),
                    acreditados: cleanNum(row[4])
                });
            }
        } else if (/^Nivel\s+Acad[eé]mico\s+\S+/i.test(nivel)) {
            const nivelLimpio = nivel.replace(/^Nivel\s+Acad[eé]mico\s+/i, '').trim();
            const tipoLimpio = (row[1] || '').replace(/^Tipo\s+de\s+Reconocimiento\s+/i, '').trim();
            const ultNum = (v) => {
                const m = String(v || '').match(/\d+/g);
                return m ? parseInt(m[m.length - 1], 10) : 0;
            };
            filasAcreditaciones.push({
                nivel: nivelLimpio,
                tipo: tipoLimpio,
                total: ultNum(row[2]),
                ofertables: ultNum(row[3]),
                acreditados: ultNum(row[4])
            });
        }

        // Tabla Padrón EGEL en columnas N:T (índices 13 a 19)
        // Nota: Si gviz/tq une encabezados (filas 1-2) en la primera fila del CSV,
        // en i === 0 debemos verificar que realmente contenga datos antes de extraer.
        let rawNivel = (row[13] || '').trim();
        let rawEgelPlus = (row[14] || '').trim();
        let rawPe = (row[15] || '').trim();
        let rawCampus = (row[16] || '').trim();
        let rawTotal = (row[17] || '').trim();
        let rawNdgs = (row[18] || '').trim();
        let rawNdgss = (row[19] || '').trim();

        // Limpiar prefijos de encabezado en caso de que gviz haya fusionado filas 1-2 con fila 3
        let nivelEgel = rawNivel.replace(/^Nivel\s*/i, '').trim();
        let egelPlus = rawEgelPlus.replace(/^EGEL\s*Plus\s*/i, '').trim();
        let peEgel = rawPe.replace(/^PE\s*/i, '').trim();
        let campusEgel = rawCampus.replace(/^Campus\s*/i, '').trim();

        const extraerUltimoDecimal = (str) => {
            const matches = String(str).match(/\d+(?:[.,]\d+)?/g);
            return matches ? matches[matches.length - 1].replace(',', '.') : '';
        };
        let totalPct = extraerUltimoDecimal(rawTotal);
        let ndgsPct = extraerUltimoDecimal(rawNdgs);
        let ndgssPct = extraerUltimoDecimal(rawNdgss);

        if (
            nivelEgel &&
            peEgel &&
            /^[ABC]$/i.test(nivelEgel) &&
            peEgel.toUpperCase() !== 'PE'
        ) {
            carrerasEgel.push({
                nivel: nivelEgel.toUpperCase(),
                egelPlus,
                pe: peEgel,
                campus: campusEgel,
                totalPct,
                ndgsPct,
                ndgssPct
            });
        }
    }

    // Reconstruir textos en caso de que gviz haya fusionado la fila 1 ("PRIMERA LÍNEA") con la fila 2 ("LÍNEA PRINCIPAL") en el CSV
    if (!textosInterfase['PRIMERA LÍNEA']) {
        const keyFusionada = Object.keys(textosInterfase).find(k => k.includes('PRIMERA LÍNEA') && k.includes('LÍNEA PRINCIPAL'));
        if (keyFusionada && data[0]) {
            const valG = (data[0][6] || '').trim();
            const valH = (data[0][7] || '').trim();
            textosInterfase['PRIMERA LÍNEA'] = 'CALIDAD Y RECONOCIMIENTO';
            textosInterfase['LÍNEA PRINCIPAL'] = valH.replace(/^CALIDAD Y RECONOCIMIENTO\s*/i, '').trim() || 'Excelencia y Acreditaciones Académicas';
        }
    }

    // ================= ACTUALIZACIÓN DEL HTML =================
    const b3 = document.getElementById('bloque-03');
    if (!b3) return;

    // 1. Textos Generales del Bloque
    if (textosInterfase['PRIMERA LÍNEA']) {
        const b3Tag = document.getElementById('b3-tag-text') || b3.querySelector('.block-tag');
        if (b3Tag) b3Tag.innerText = textosInterfase['PRIMERA LÍNEA'];
    }
    if (textosInterfase['LÍNEA PRINCIPAL']) b3.querySelector('.block-title').innerText = textosInterfase['LÍNEA PRINCIPAL'];
    if (textosInterfase['INTRODUCCIÓN']) setSafeHTML(b3.querySelector('.block-lead'), textosInterfase['INTRODUCCIÓN']);
    if (textosInterfase['FECHA DE CORTE']) b3.querySelector('.block-date').innerText = `Corte al ${textosInterfase['FECHA DE CORTE'].toLowerCase()}`;

    // 2. Tarjeta 1 (Reconstruyendo el texto con los números 64, 63 y el 100%)
    if (filasAcreditaciones.length > 0) {
        const t1 = filasAcreditaciones[0];
        animarDato(document.querySelector('.t1-num'), t1.acreditados);
        
        const t1Total = document.querySelector('.t1-total');
        if (t1Total) t1Total.innerText = t1.ofertables;
        
        animarDato(document.querySelector('.t1-pct'), 100);

        // Inyectar párrafo dinámico con el total (64) y acreditados (63)
        const t1Desc = document.querySelector('.t1-desc');
        if (t1Desc) {
        setSafeHTML(t1Desc, `Del total de <strong>${t1.total} programas educativos</strong> de licenciatura, ${t1.ofertables} son evaluables; el <strong>100%</strong> de ellos están acreditados y reconocidos por algún organismo nacional.`);
        }
    }
    if (textosInterfase['TARJETA 1 PRIMERA LÍNEA']) document.querySelector('.t1-tag').innerText = textosInterfase['TARJETA 1 PRIMERA LÍNEA'];
    if (textosInterfase['TARJETA 1 PRINCIPAL']) document.querySelector('.t1-title').innerText = textosInterfase['TARJETA 1 PRINCIPAL'];
    if (textosInterfase['TARJETA 1 SECUNDARIA']) document.querySelector('.t1-sub').innerText = textosInterfase['TARJETA 1 SECUNDARIA'];

    // 3. Tarjeta 2 (CONAHCYT - 100%)
    if (textosInterfase['TARJETA 2 PRIMERA LÍNEA']) document.querySelector('.t2-tag').innerText = textosInterfase['TARJETA 2 PRIMERA LÍNEA'];
    if (textosInterfase['TARJETA 2 PRINCIPAL']) document.querySelector('.t2-title').innerText = textosInterfase['TARJETA 2 PRINCIPAL'];
    
    // Calcular el porcentaje real de posgrados (FilasAcreditaciones[1] corresponde a Posgrado/CONAHCYT)
    let porcentajeT2 = 100; // Valor por defecto
    if (filasAcreditaciones.length > 1) {
        const t2 = filasAcreditaciones[1];
        porcentajeT2 = t2.ofertables > 0 ? Math.round((t2.acreditados / t2.ofertables) * 100) : 0;
    }

    // Reconstruir el texto inyectando el porcentaje y el nombre del sistema en negritas
    const t2Desc = document.querySelector('.t2-desc');
    if (t2Desc) {
        setSafeHTML(t2Desc, `El <strong>${porcentajeT2}%</strong> de nuestros programas educativos de posgrado ofertables se encuentran avalados y vigentes en el <strong>Sistema Nacional de Posgrados (SNP)</strong>.`);
    }
    if (textosInterfase['TARJETA 2 COMENTARIO']) document.querySelector('.t2-footer').innerText = textosInterfase['TARJETA 2 COMENTARIO'];
    
    // Animamos el gráfico con la variable calculada en lugar del 100 fijo
    animarDato(document.querySelector('.t2-pct'), porcentajeT2);

    // 4. Tarjeta 3 (Internacional)
    if (filasAcreditaciones.length > 2) {
        animarDato(document.querySelector('.t3-num'), filasAcreditaciones[2].acreditados);
    }
    if (textosInterfase['TARJETA 3 PRIMERA LÍNEA']) document.querySelector('.t3-tag').innerText = textosInterfase['TARJETA 3 PRIMERA LÍNEA'];
    if (textosInterfase['TARJETA 3 PRINCIPAL']) document.querySelector('.t3-title').innerText = textosInterfase['TARJETA 3 PRINCIPAL'];
    if (textosInterfase['TARJETA 3 SECUNDARIA']) document.querySelector('.t3-sub').innerText = textosInterfase['TARJETA 3 SECUNDARIA'];
    if (textosInterfase['TARJETA 3 COMENTARIO']) setSafeHTML(document.querySelector('.t3-desc'), textosInterfase['TARJETA 3 COMENTARIO']);

    // 5. Tarjeta 4 (Padrón EGEL)
    if (filasAcreditaciones.length > 3) {
        animarDato(document.querySelector('.t4-num'), filasAcreditaciones[3].acreditados);
    }
    if (textosInterfase['TARJETA 4 PRIMERA LÍNEA']) document.querySelector('.t4-tag').innerText = textosInterfase['TARJETA 4 PRIMERA LÍNEA'];
    if (textosInterfase['TARJETA 4 PRINCIPAL']) document.querySelector('.t4-title').innerText = textosInterfase['TARJETA 4 PRINCIPAL'];
    if (textosInterfase['TARJETA 4 SECUNDARIA']) document.querySelector('.t4-sub').innerText = textosInterfase['TARJETA 4 SECUNDARIA'];
    if (textosInterfase['TARJETA 4 COMENTARIO']) setSafeHTML(document.querySelector('.t4-desc'), textosInterfase['TARJETA 4 COMENTARIO']);

    // 6. Tarjeta 5 (Posgrados Globales)
    if (filasAcreditaciones.length > 4) {
        animarDato(document.querySelector('.t5-num'), filasAcreditaciones[4].acreditados);
    }
    if (textosInterfase['TARJETA 5 PRIMERA LÍNEA']) document.querySelector('.t5-tag').innerText = textosInterfase['TARJETA 5 PRIMERA LÍNEA'];
    if (textosInterfase['TARJETA 5 PRINCIPAL']) document.querySelector('.t5-title').innerText = textosInterfase['TARJETA 5 PRINCIPAL'];
    if (textosInterfase['TARJETA 5 SECUNDARIA']) document.querySelector('.t5-sub').innerText = textosInterfase['TARJETA 5 SECUNDARIA'];
    if (textosInterfase['TARJETA 5 COMENTARIO']) setSafeHTML(document.querySelector('.t5-desc'), textosInterfase['TARJETA 5 COMENTARIO']);

    // 7. Modal Padrón EGEL (Tabla N1:T28)
    const modalEgel = document.getElementById('modalEgel');
    const cardPadronEgel = document.getElementById('card-padron-egel');
    const closeModalEgel = document.getElementById('close-modal-egel');
    const egelTableBody = document.getElementById('egel-table-body');
    const egelFilterButtons = document.getElementById('egel-filter-buttons');

    if (modalEgel && cardPadronEgel) {
        const abrirModalEgel = () => {
            modalEgel.classList.add('open');
            syncModalScrollLock();
        };
        const cerrarModalEgel = () => {
            modalEgel.classList.remove('open');
            syncModalScrollLock();
        };

        cardPadronEgel.addEventListener('click', abrirModalEgel);
        cardPadronEgel.addEventListener('keydown', (e) => {
            if (e.key === 'Enter' || e.key === ' ') {
                e.preventDefault();
                abrirModalEgel();
            }
        });
        if (closeModalEgel) closeModalEgel.addEventListener('click', cerrarModalEgel);
        modalEgel.addEventListener('click', function(e) {
            if (e.target === this) cerrarModalEgel();
        });
    }

    if (egelTableBody && carrerasEgel.length > 0) {
        const formatearPct = (val) => {
            if (!val) return '-';
            const limpio = String(val).replace('%', '').trim();
            const num = parseFloat(limpio);
            return isNaN(num) ? `${escapeHTML(limpio)}%` : `${num.toFixed(1)}%`;
        };

        const colorNivel = (niv) => {
            const n = String(niv).toUpperCase();
            if (n === 'A') return 'background: rgba(0, 168, 143, 0.15); color: #007A68; border: 1px solid rgba(0, 168, 143, 0.35);';
            if (n === 'B') return 'background: rgba(21, 96, 130, 0.14); color: var(--uaa-teal); border: 1px solid rgba(21, 96, 130, 0.3);';
            return 'background: rgba(249, 177, 34, 0.22); color: var(--uaa-navy); border: 1px solid rgba(249, 177, 34, 0.45);';
        };

        const renderizarTablaEgel = (filtroNivel = 'TODOS') => {
            const filtradas = filtroNivel === 'TODOS'
                ? carrerasEgel
                : carrerasEgel.filter(c => c.nivel.toUpperCase() === filtroNivel);

            const filasHtml = filtradas.map(c => `
                <tr>
                    <td style="text-align: center;">
                        <span style="display: inline-flex; align-items: center; justify-content: center; min-width: 30px; height: 26px; padding: 0 8px; border-radius: 8px; font-weight: 800; font-size: 13px; ${colorNivel(c.nivel)}">${escapeHTML(c.nivel)}</span>
                    </td>
                    <td style="width: auto; white-space: normal;">
                        <span style="display: inline-flex; align-items: center; gap: 12px;">
                            <span class="career-icon" aria-hidden="true"></span>
                            <span class="career-name" style="font-weight: 600; color: var(--uaa-navy);">${escapeHTML(c.pe)}</span>
                        </span>
                    </td>
                    <td style="color: var(--text-secondary); font-weight: 500;">${escapeHTML(c.campus)}</td>
                    <td class="text-right" style="font-weight: 800; color: var(--uaa-navy);">${formatearPct(c.totalPct)}</td>
                    <td class="text-right col-gender">${formatearPct(c.ndgsPct)}</td>
                    <td class="text-right col-gender" style="padding-right: clamp(22px, 3vw, 34px);">${formatearPct(c.ndgssPct)}</td>
                </tr>
            `).join('');

            setSafeHTML(egelTableBody, filasHtml);
        };

        if (egelFilterButtons) {
            const conteos = carrerasEgel.reduce((acc, c) => {
                const k = c.nivel.toUpperCase();
                acc[k] = (acc[k] || 0) + 1;
                return acc;
            }, {});
            const nivelesUnicos = Object.keys(conteos).sort();

            const btnBaseStyle = 'padding: 6px 14px; border-radius: 99px; font-size: 12px; font-weight: 700; cursor: pointer; transition: 0.2s; border: 1px solid rgba(22, 48, 114, 0.15);';
            const htmlBotones = [
                `<span class="egel-filter-pill is-active" data-nivel="TODOS" role="button" tabindex="0" style="${btnBaseStyle} background: var(--uaa-navy); color: #fff;">Todos (${carrerasEgel.length})</span>`,
                ...nivelesUnicos.map(niv => `<span class="egel-filter-pill" data-nivel="${escapeHTML(niv)}" role="button" tabindex="0" style="${btnBaseStyle} background: rgba(255,255,255,0.8); color: var(--uaa-navy);">Nivel ${escapeHTML(niv)} (${conteos[niv]})</span>`)
            ].join('');

            setSafeHTML(egelFilterButtons, htmlBotones);

            const pills = egelFilterButtons.querySelectorAll('.egel-filter-pill');
            const activarFiltro = (pillSeleccionado) => {
                const niv = pillSeleccionado.getAttribute('data-nivel') || 'TODOS';
                pills.forEach(p => {
                    const activo = p === pillSeleccionado;
                    p.classList.toggle('is-active', activo);
                    p.style.background = activo ? 'var(--uaa-navy)' : 'rgba(255,255,255,0.8)';
                    p.style.color = activo ? '#fff' : 'var(--uaa-navy)';
                });
                renderizarTablaEgel(niv);
            };

            pills.forEach(pill => {
                pill.addEventListener('click', () => activarFiltro(pill));
                pill.addEventListener('keydown', (e) => {
                    if (e.key === 'Enter' || e.key === ' ') {
                        e.preventDefault();
                        activarFiltro(pill);
                    }
                });
            });
        }

        renderizarTablaEgel('TODOS');
    }

    })
    .catch(error => {
    console.error('Detalle del error en Bloque 03:', error);
    });
});

// =========================================================================
// AUTOMATIZACIÓN BLOQUE 04: BECAS Y APOYOS (GRÁFICA HISTÓRICA DINÁMICA)
// =========================================================================
window.addEventListener('DOMContentLoaded', () => {
fetchSheetData('04_Becas').then(data => {
    
    let textosInterfase = {};
    let inversiones = [];
    let beneficiarios = [];
    let historico = [];

    for (let i = 0; i < data.length; i++) {
        const row = data[i];
        if (!row || row.length === 0) continue;

        const keyTexto = (row[6] || '').trim();
        if (keyTexto) {
        textosInterfase[keyTexto] = { h: (row[7] || '').trim(), i: (row[8] || '').trim() };
        }

        let cat = (row[0] || '').trim();
        let rubroCol = (row[1] || '').trim();
        let valorCol = cleanNum(row[2]);

        if (cat && cat !== 'Categoría') {
        let catLower = cat.normalize("NFD").replace(/[\u0300-\u036f]/g, "").toLowerCase();
        if (catLower.includes('inversio')) {
            inversiones.push({ rubro: rubroCol, valor: valorCol });
        } else if (catLower.includes('beneficiar')) {
            beneficiarios.push({ rubro: rubroCol, valor: valorCol });
        } else if (catLower.includes('historico')) {
            historico.push({ anio: rubroCol, valor: valorCol });
        }
        }
    }

    // 1. Textos Generales
    if (textosInterfase['PRIMERA LÍNEA']) document.getElementById('b4-tag-text').innerText = textosInterfase['PRIMERA LÍNEA'].h;
    if (textosInterfase['LÍNEA PRINCIPAL']) document.getElementById('b4-title').innerText = textosInterfase['LÍNEA PRINCIPAL'].h;
    if (textosInterfase['INTRODUCCIÓN']) document.getElementById('b4-lead').innerText = textosInterfase['INTRODUCCIÓN'].h;
    if (textosInterfase['FECHA DE CORTE']) document.getElementById('b4-date').innerText = `Corte al ${textosInterfase['FECHA DE CORTE'].h.toLowerCase()}`;
    if (textosInterfase['LINK']) {
        const link = document.getElementById('b4-link');
        setSafeHTML(link, `${textosInterfase['LINK'].h} &#8599;`);
        link.href = safeUrl(textosInterfase['LINK'].i);
    }

    // 2. Tarjeta Inversión Total
    if (textosInterfase['TARJETA 1 PRIMERA LÍNEA']) document.getElementById('b4-t1-tag').innerText = textosInterfase['TARJETA 1 PRIMERA LÍNEA'].h;
    let totalInversion = inversiones.reduce((sum, item) => sum + item.valor, 0);
    document.getElementById('b4-total-inv').setAttribute('data-target', totalInversion);

    let htmlBreakdown = '';
    inversiones.forEach(inv => {
        htmlBreakdown += `
        <div class="breakdown-item">
            <div class="breakdown-header"><span class="breakdown-label">${inv.rubro}</span><span class="breakdown-val counter" data-target="${inv.valor}" data-prefix="$">0</span></div>
            <div class="progress-track"><div class="progress-fill" data-value="${inv.valor}" data-total="${totalInversion}" style="background: #565D6D; width: 0%;"></div></div>
        </div>`;
    });
    setSafeHTML(document.getElementById('b4-breakdown'), htmlBreakdown);

    // 3. Tarjeta Beneficiarios
    if (textosInterfase['TARJETA 2 PRIMERA LÍNEA']) document.getElementById('b4-t2-tag').innerText = textosInterfase['TARJETA 2 PRIMERA LÍNEA'].h;
    if (textosInterfase['TARJETA 2 SECUNDARIA']) document.getElementById('b4-t2-desc').innerText = textosInterfase['TARJETA 2 SECUNDARIA'].h;

    let totalBeneficiarios = beneficiarios.reduce((sum, item) => sum + item.valor, 0);
    document.getElementById('b4-total-beneficiarios').setAttribute('data-target', totalBeneficiarios);

    let htmlBeneficiarios = '';
    beneficiarios.forEach(ben => {
        htmlBeneficiarios += `
        <div class="beneficiary-row"><span class="beneficiary-num counter" data-target="${ben.valor}">0</span><span class="beneficiary-text">${ben.rubro}</span></div>`;
    });
    setSafeHTML(document.getElementById('b4-beneficiarios'), htmlBeneficiarios);

    // 4. Histórico de Becas
    const minYear = historico.length > 0 ? historico[0].anio : '2018';
    const maxYear = historico.length > 0 ? historico[historico.length - 1].anio : '2025';
    document.getElementById('b4-t3-tag').innerText = `Histórico de Becas Otorgadas (${minYear} - ${maxYear})`;

    const maxHistorico = Math.max(...historico.map(h => h.valor), 0);
    let htmlBars = '';
    let htmlXAxis = '';

    historico.forEach(hist => {
        const porcentaje = maxHistorico > 0 ? (hist.valor / maxHistorico) * 100 : 0;
        htmlBars += `
        <div class="chart-bar-group"><span class="history-val-label counter" data-target="${hist.valor}">0</span><div class="history-bar-col" data-height="${porcentaje.toFixed(1)}%" style="height: 0%;"></div></div>`;
        htmlXAxis += `<div class="x-axis-label">${hist.anio}</div>`;
    });

    const historyChart = document.getElementById('b4-history-chart');
    const historyXaxis = document.getElementById('b4-history-xaxis');

    setSafeHTML(historyChart, htmlBars);
    setSafeHTML(historyXaxis, htmlXAxis);

    // 5. Nota al pie del Bloque 04 (celda G9="NOTA", H9=texto)
    const b4Footnote = document.getElementById('b4-footnote');
    const textoNotaB4 = textosInterfase['NOTA']?.h || '';
    if (b4Footnote && textoNotaB4) {
        const notaLimpia = textoNotaB4.replace(/^\*?Nota:\s*\*?/i, '').trim();
        b4Footnote.replaceChildren();
        const etiquetaNota = document.createElement('strong');
        etiquetaNota.textContent = 'Nota: ';
        b4Footnote.append(etiquetaNota, document.createTextNode(notaLimpia));
        b4Footnote.hidden = false;
    }

    // ESTA ES LA SOLUCIÓN: Sobrescribe el CSS para que la cuadrícula 
    // tenga exactamente tantas columnas como años haya en Google Sheets
    historyChart.style.gridTemplateColumns = `repeat(${historico.length}, 1fr)`;
    historyXaxis.style.gridTemplateColumns = `repeat(${historico.length}, 1fr)`;

    // =========================================================================
    // DEVOLVER ANIMACIONES E INTERACTIVIDAD AL DOM INYECTADO
    // =========================================================================
    if (historyChart) {
        const groups = historyChart.querySelectorAll('.chart-bar-group');
        groups.forEach(group => {
        group.addEventListener('click', () => {
            if (group.classList.contains('active')) {
            group.classList.remove('active');
            historyChart.classList.remove('has-active');
            } else {
            groups.forEach(g => g.classList.remove('active'));
            group.classList.add('active');
            historyChart.classList.add('has-active');
            }
        });
        });
    }

    setTimeout(() => {
        const cardsContainer = document.getElementById('bloque-04-cards');
        if(!cardsContainer) return;

        cardsContainer.querySelectorAll('.counter').forEach(c => {
        const target = parseFloat(c.getAttribute('data-target') || 0);
        const prefix = c.getAttribute('data-prefix') || '';
        animarDato(c, target, prefix);
        });

        cardsContainer.querySelectorAll('.progress-fill').forEach(f => {
        const val = parseFloat(f.getAttribute('data-value') || 0);
        const tot = parseFloat(f.getAttribute('data-total') || 1);
        if(tot > 0) f.style.width = (val / tot * 100) + '%';
        });

        cardsContainer.querySelectorAll('.history-bar-col').forEach(b => {
        b.style.height = b.getAttribute('data-height');
        });
    }, 50); 

    })
    .catch(error => {
    console.error('Detalle del error en Bloque 04:', error);
    });
});

// =========================================================================
// AUTOMATIZACIÓN BLOQUE 05: EGRESADOS E IMPACTO HISTÓRICO (CORREGIDO)
// =========================================================================
window.addEventListener('DOMContentLoaded', () => {
fetchSheetData('05_Egresados').then(data => {
    
    let textosInterfase = {};
    let nivelesEgresados = [];
    let aniosMeta = [];
    let aniosSerie = [];
    const mapaCarreras = new Map();
    let headerCarrerasEncontrado = false;

    for (let i = 0; i < data.length; i++) {
        const row = data[i];
        if (!row || row.length === 0) continue;

        // Textos de configuración: ahora en Col D, E y F (índices 3, 4 y 5),
        // manteniendo respaldo por si estuvieran en G, H, I
        const colD = (row[3] || '').trim();
        const colG = (row[6] || '').trim();
        if (colD) {
            textosInterfase[colD] = {
                h: (row[4] || '').trim(),
                i: (row[5] || '').trim()
            };
        } else if (colG && !colG.toLowerCase().includes('nivel')) {
            textosInterfase[colG] = {
                h: (row[7] || '').trim(),
                i: (row[8] || '').trim()
            };
        }

        // Datos de la tabla resumen (Col A y B)
        let nivelTexto = (row[0] || '').trim();
        let egresadosVal = cleanNum(row[1]);

        if (nivelTexto && !nivelTexto.toLowerCase().includes('nivel') && egresadosVal > 0) {
            nivelesEgresados.push({ nombre: nivelTexto, valor: egresadosVal });
        }

        // Tabla detallada por Nivel (H), Centro (I), Programa Educativo (L) y años dinámicos (M:...)
        const colH = (row[7] || '').trim();
        if (!headerCarrerasEncontrado && /^NIVEL$/i.test(colH)) {
            headerCarrerasEncontrado = true;
            for (let col = 12; col < row.length; col++) {
                const celdaAnio = String(row[col] ?? '').trim();
                if (/^(19|20)\d{2}$/.test(celdaAnio)) {
                    aniosMeta.push({ label: celdaAnio, colIndex: col });
                }
            }
            aniosSerie = aniosMeta.map(a => a.label);
        } else if (headerCarrerasEncontrado && colH && !/^NIVEL$/i.test(colH)) {
            const centro = (row[8] || '').trim();
            const carrera = (row[11] || '').trim();
            const valores = aniosMeta.map(a => cleanNum(row[a.colIndex]));
            const total = valores.reduce((sum, v) => sum + v, 0);

            // Sumar renglones con el mismo Programa Educativo dentro del mismo Nivel y Centro
            const claveCarrera = `${colH.toUpperCase()}||${centro.toUpperCase()}||${carrera.replace(/\s+/g, ' ').toUpperCase()}`;
            if (mapaCarreras.has(claveCarrera)) {
                const existente = mapaCarreras.get(claveCarrera);
                valores.forEach((v, idx) => {
                    existente.valores[idx] += v;
                });
                existente.total += total;
            } else {
                mapaCarreras.set(claveCarrera, { nivel: colH, centro, carrera, valores, total });
            }
        }
    }

    const egresadosPorCarrera = Array.from(mapaCarreras.values());

    // Agrupar la serie histórica por los 3 niveles principales para mantener la gráfica por nivel
    const agruparNivelSerie = (nivel) => {
        const n = nivel.toLowerCase();
        if (n.includes('media') || n.includes('bachillerato')) return 'Educación Media';
        if (n.includes('licenciatura')) return 'Licenciatura';
        return 'Posgrado';
    };

    const mapaSeriesNivel = new Map();
    egresadosPorCarrera.forEach(item => {
        const grupo = agruparNivelSerie(item.nivel);
        if (!mapaSeriesNivel.has(grupo)) {
            mapaSeriesNivel.set(grupo, new Array(aniosSerie.length).fill(0));
        }
        const acum = mapaSeriesNivel.get(grupo);
        item.valores.forEach((v, idx) => {
            acum[idx] += v;
        });
    });

    const seriesPorNivel = Array.from(mapaSeriesNivel.entries())
        .filter(([, valores]) => valores.some(v => v > 0))
        .map(([nombre, valores]) => ({ nombre, valores }));

    // Respaldo si gviz fusionó PRIMERA LÍNEA y LÍNEA PRINCIPAL en D1:F2
    if (!textosInterfase['PRIMERA LÍNEA']) {
        const keyFus = Object.keys(textosInterfase).find(k => k.includes('PRIMERA LÍNEA') && k.includes('LÍNEA PRINCIPAL'));
        if (keyFus && data[0]) {
            const valE = (data[0][4] || '').trim();
            textosInterfase['PRIMERA LÍNEA'] = { h: 'EGRESADOS', i: '' };
            textosInterfase['LÍNEA PRINCIPAL'] = { h: valE.replace(/^EGRESADOS\s*/i, '').trim() || 'Impacto Histórico', i: '' };
        }
    }
    // Respaldo si gviz fusionó fila 1 y 2 en A1:B2
    if (nivelesEgresados.length === 2 && data[0]) {
        const rawA = (data[0][0] || '').trim();
        const rawB = (data[0][1] || '').trim();
        if (/^Nivel\s+Educativo\s+\S+/i.test(rawA)) {
            const nomA = rawA.replace(/^Nivel\s+Educativo\s+/i, '').trim();
            const numsB = rawB.match(/\d[\d,.]*/g);
            const valB = numsB ? cleanNum(numsB[numsB.length - 1]) : 0;
            if (nomA && valB > 0) {
                nivelesEgresados.unshift({ nombre: nomA, valor: valB });
            }
        }
    }

    const b5 = document.getElementById('bloque-05-cards');
    if (!b5) return;

    // 1. Textos Generales
    if (textosInterfase['PRIMERA LÍNEA']) document.getElementById('b5-tag-text').innerText = textosInterfase['PRIMERA LÍNEA'].h;
    if (textosInterfase['LÍNEA PRINCIPAL']) document.getElementById('b5-title').innerText = textosInterfase['LÍNEA PRINCIPAL'].h;
    
    // CORRECCIÓN: Armamos la introducción combinando Col H y Col I (con etiqueta strong)
    if (textosInterfase['INTRODUCCIÓN']) {
        let introHTML = textosInterfase['INTRODUCCIÓN'].h;
        if (textosInterfase['INTRODUCCIÓN'].i) {
        introHTML += ` <strong>${textosInterfase['INTRODUCCIÓN'].i}</strong>.`;
        }
        setSafeHTML(document.getElementById('b5-lead'), introHTML);
    }

    if (textosInterfase['FECHA DE CORTE']) document.getElementById('b5-date').innerText = `Corte al ${textosInterfase['FECHA DE CORTE'].h.toLowerCase()}`;

    // 2. Tarjeta Histórico (Lado izquierdo)
    if (textosInterfase['TARJETA 1 PRIMERA LÍNEA']) document.getElementById('b5-t1-tag').innerText = textosInterfase['TARJETA 1 PRIMERA LÍNEA'].h;
    if (textosInterfase['TARJETA 1 SECUNDARIA']) document.getElementById('b5-t1-desc').innerText = textosInterfase['TARJETA 1 SECUNDARIA'].h;
    
    let totalEgresados = nivelesEgresados.reduce((sum, item) => sum + item.valor, 0);
    document.getElementById('b5-total-num').setAttribute('data-target', totalEgresados);

    let htmlBreakdown = '';
    const coloresUAA = { 'licenciatura': 'var(--uaa-navy)', 'media': 'var(--uaa-teal)', 'posgrado': 'var(--uaa-magenta)' };

    nivelesEgresados.forEach(niv => {
        let color = 'var(--uaa-navy)';
        const nomLow = niv.nombre.toLowerCase();
        if (nomLow.includes('media') || nomLow.includes('bachillerato')) color = coloresUAA['media'];
        if (nomLow.includes('posgrado') || nomLow.includes('maestría') || nomLow.includes('doctorado')) color = coloresUAA['posgrado'];

        htmlBreakdown += `
        <div class="breakdown-item">
            <div class="breakdown-header"><span class="breakdown-label">${niv.nombre}</span><span class="breakdown-val counter" data-target="${niv.valor}">0</span></div>
            <div class="progress-track"><div class="progress-fill" data-value="${niv.valor}" data-total="${totalEgresados}" style="background: ${color}; width: 0%;"></div></div>
        </div>`;
    });
    setSafeHTML(document.getElementById('b5-breakdown'), htmlBreakdown);

    // 3. Tarjeta Gráfica de Dona (Lado derecho)
    if (textosInterfase['TARJETA 2 PRIMERA LÍNEA']) document.getElementById('b5-t2-tag').innerText = textosInterfase['TARJETA 2 PRIMERA LÍNEA'].h;

    const R = 70;
    const CIRCUMFERENCE = 2 * Math.PI * R;
    let htmlDonutLabels = '';
    let htmlDonutSegments = '';
    let currentOffset = 0;
    
    const posiciones = [
        'bottom: 10%; right: -25%;',
        'top: 25%; left: -25%;',
        'top: -10%; left: 30%;'
    ];

    nivelesEgresados.sort((a, b) => b.valor - a.valor);

    nivelesEgresados.forEach((niv, index) => {
        let color = 'var(--uaa-navy)';
        const nomLow = niv.nombre.toLowerCase();
        if (nomLow.includes('media') || nomLow.includes('bachillerato')) color = 'var(--uaa-teal)';
        if (nomLow.includes('posgrado') || nomLow.includes('maestría') || nomLow.includes('doctorado')) color = 'var(--uaa-magenta)';

        const pct = totalEgresados > 0 ? (niv.valor / totalEgresados) * 100 : 0;
        const dashLength = (pct / 100) * CIRCUMFERENCE;
        const coord = posiciones[index] || posiciones[0];

        htmlDonutLabels += `
        <div class="floating-label" style="${coord} transition-delay: 0.${index+1}s;">
            <span class="dot" style="background: ${color};"></span>
            <span>${niv.nombre} <strong>${pct.toFixed(1)}%</strong></span>
        </div>`;
        
        htmlDonutSegments += `
        <circle class="donut-segment" cx="90" cy="90" r="${R}" stroke="${color}" data-dash="${dashLength} ${CIRCUMFERENCE}" stroke-dashoffset="${-currentOffset}" style="stroke-dasharray: 0 440;"></circle>`;
        
        currentOffset += dashLength;
    });

    const htmlDonutFull = `
        <div class="donut-wrapper">
        ${htmlDonutLabels}
        <svg class="donut-svg" viewBox="0 0 180 180">
            <circle class="donut-circle-bg" cx="90" cy="90" r="70" />
            ${htmlDonutSegments}
        </svg>
        <div class="donut-center-info">
            <div class="donut-center-total">100%</div>
            <div class="donut-center-label">Total</div>
        </div>
        </div>
    `;
    setSafeHTML(document.getElementById('b5-donut-container'), htmlDonutFull);

    // 4. Serie de Tiempo Histórica por Nivel Educativo (Columnas H:Y)
    const tsCard = document.getElementById('b5-timeseries-card');
    const tsChartWrap = document.getElementById('b5-ts-chart-wrap');
    const tsLegend = document.getElementById('b5-ts-legend');
    const tsDetail = document.getElementById('b5-ts-detail');
    const tsTitle = document.getElementById('b5-ts-title');
    const tsFilterBtns = document.querySelectorAll('#b5-ts-filter .segment-btn');

    if (tsCard && tsChartWrap && aniosSerie.length > 0 && seriesPorNivel.length > 0) {
        tsCard.style.display = '';
        const anioIni = aniosSerie[0];
        const anioFin = aniosSerie[aniosSerie.length - 1];
        if (tsTitle) {
            tsTitle.textContent = `Evolución Histórica de Egresados (${anioIni} – ${anioFin})`;
        }

        const clasificarSerie = (nombre) => {
            const n = nombre.toLowerCase();
            if (n.includes('licenciatura')) return { id: 'licenciatura', label: nombre, hex: '#163072', fill: 'rgba(22, 48, 114, 0.14)' };
            if (n.includes('media') || n.includes('bachillerato')) return { id: 'media', label: nombre, hex: '#156082', fill: 'rgba(21, 96, 130, 0.14)' };
            return { id: 'posgrado', label: nombre, hex: '#BE0068', fill: 'rgba(190, 0, 104, 0.14)' };
        };

        const seriesMeta = seriesPorNivel.map(s => ({
            ...s,
            ...clasificarSerie(s.nombre)
        }));

        // Orden visual consistente: Licenciatura, Educación Media, Posgrado
        const ordenPrioridad = { licenciatura: 1, media: 2, posgrado: 3 };
        seriesMeta.sort((a, b) => (ordenPrioridad[a.id] || 9) - (ordenPrioridad[b.id] || 9));

        let filtroActivo = 'todos';
        let indiceAnioSeleccionado = aniosSerie.length - 1;

        const construirCurvaSuave = (pts) => {
            if (pts.length === 0) return '';
            if (pts.length === 1) return `M ${pts[0].x.toFixed(1)} ${pts[0].y.toFixed(1)}`;
            let d = `M ${pts[0].x.toFixed(1)} ${pts[0].y.toFixed(1)}`;
            for (let i = 0; i < pts.length - 1; i++) {
                const p0 = pts[i === 0 ? 0 : i - 1];
                const p1 = pts[i];
                const p2 = pts[i + 1];
                const p3 = pts[i + 2 < pts.length ? i + 2 : i + 1];
                const cp1x = p1.x + (p2.x - p0.x) / 6;
                const cp1y = p1.y + (p2.y - p0.y) / 6;
                const cp2x = p2.x - (p3.x - p1.x) / 6;
                const cp2y = p2.y - (p3.y - p1.y) / 6;
                d += ` C ${cp1x.toFixed(1)} ${cp1y.toFixed(1)}, ${cp2x.toFixed(1)} ${cp2y.toFixed(1)}, ${p2.x.toFixed(1)} ${p2.y.toFixed(1)}`;
            }
            return d;
        };

        const actualizarDetalleAnio = (idx, activas) => {
            if (!tsDetail) return;
            const anio = aniosSerie[idx];
            const totalAnio = activas.reduce((acc, s) => acc + (s.valores[idx] || 0), 0);
            const badges = activas.map(s => {
                const val = s.valores[idx] || 0;
                const pct = totalAnio > 0 ? ((val / totalAnio) * 100).toFixed(1) : '0.0';
                return `
                    <div style="display: flex; align-items: center; gap: 10px; background: #fff; padding: 8px 14px; border-radius: 12px; border: 1px solid rgba(22,48,114,0.08); box-shadow: 0 2px 6px rgba(22,48,114,0.04);">
                        <span style="width: 10px; height: 10px; border-radius: 50%; background: ${s.hex}; flex-shrink: 0;"></span>
                        <div>
                            <div style="font-size: 11px; color: var(--text-secondary); font-weight: 600;">${escapeHTML(s.label)}</div>
                            <div style="font-size: 15px; font-weight: 800; color: var(--uaa-navy);">
                                ${val.toLocaleString('es-MX')}
                                ${activas.length > 1 ? `<span style="font-size: 11px; font-weight: 600; color: var(--text-muted); margin-left: 4px;">(${pct}%)</span>` : ''}
                            </div>
                        </div>
                    </div>`;
            }).join('');

            const htmlDetalle = `
                <div style="display: flex; align-items: center; gap: 14px;">
                    <div style="background: var(--uaa-navy); color: #fff; padding: 8px 16px; border-radius: 12px; text-align: center;">
                        <div style="font-size: 10px; text-transform: uppercase; letter-spacing: 0.08em; opacity: 0.85;">Año consultado</div>
                        <div style="font-size: 20px; font-weight: 800; line-height: 1.1;">${escapeHTML(anio)}</div>
                    </div>
                    <div>
                        <div style="font-size: 11px; font-weight: 700; text-transform: uppercase; color: var(--text-secondary); letter-spacing: 0.05em;">
                            ${activas.length > 1 ? 'Total de egresados en el año' : `Egresados de ${escapeHTML(activas[0].label)}`}
                        </div>
                        <div style="font-size: 24px; font-weight: 800; color: var(--uaa-navy); line-height: 1.1;">
                            ${totalAnio.toLocaleString('es-MX')} <span style="font-size: 12px; font-weight: 600; color: var(--text-muted);">egresados</span>
                        </div>
                    </div>
                </div>
                <div style="display: flex; flex-wrap: wrap; gap: 10px;">
                    ${badges}
                </div>
            `;
            setSafeHTML(tsDetail, htmlDetalle);
        };

        const renderSerieTiempo = () => {
            const activas = filtroActivo === 'todos'
                ? seriesMeta
                : seriesMeta.filter(s => s.id === filtroActivo);

            if (!activas.length) return;

            // Leyenda + acumulado del periodo
            if (tsLegend) {
                const itemsLeyenda = activas.map(s => {
                    const sumaSerie = s.valores.reduce((a, b) => a + b, 0);
                    return `
                        <div style="display: inline-flex; align-items: center; gap: 8px; padding: 6px 12px; border-radius: 99px; background: rgba(255,255,255,0.75); border: 1px solid rgba(22,48,114,0.08); font-size: 12.5px;">
                            <span style="width: 10px; height: 10px; border-radius: 50%; background: ${s.hex};"></span>
                            <span style="font-weight: 600; color: var(--text-primary);">${escapeHTML(s.label)}:</span>
                            <strong style="color: var(--uaa-navy);">${sumaSerie.toLocaleString('es-MX')}</strong>
                            <span style="font-size: 11px; color: var(--text-muted);">(${anioIni}–${anioFin})</span>
                        </div>`;
                }).join('');

                setSafeHTML(tsLegend, `
                    <div style="display: flex; flex-wrap: wrap; gap: 8px;">${itemsLeyenda}</div>
                    <div style="font-size: 12px; color: var(--text-muted);">Pasa el cursor o haz clic sobre cualquier año para inspeccionar el desglose</div>
                `);
            }

            // Dimensiones SVG
            const W = 960;
            const H = 310;
            const padL = 56;
            const padR = 26;
            const padT = 24;
            const padB = 42;
            const plotW = W - padL - padR;
            const plotH = H - padT - padB;

            const todosValores = activas.flatMap(s => s.valores);
            const rawMax = Math.max(...todosValores, 10);
            const magnitud = Math.pow(10, Math.floor(Math.log10(rawMax)));
            const pasoGrid = Math.ceil((rawMax / 4) / (magnitud / 2)) * (magnitud / 2) || 500;
            const maxY = pasoGrid * 4;

            const xCoord = (i) => aniosSerie.length > 1
                ? padL + (i / (aniosSerie.length - 1)) * plotW
                : padL + plotW / 2;
            const yCoord = (v) => padT + plotH - (Math.min(v, maxY) / maxY) * plotH;

            // Líneas horizontales de referencia
            let gridHtml = '';
            for (let g = 0; g <= 4; g++) {
                const valG = g * pasoGrid;
                const yG = yCoord(valG);
                gridHtml += `
                    <line x1="${padL}" y1="${yG.toFixed(1)}" x2="${W - padR}" y2="${yG.toFixed(1)}" stroke="rgba(22, 48, 114, 0.08)" stroke-dasharray="${g === 0 ? 'none' : '4 4'}" stroke-width="1"></line>
                    <text x="${padL - 10}" y="${(yG + 4).toFixed(1)}" text-anchor="end" fill="#64748B" font-size="11" font-weight="600">${valG.toLocaleString('es-MX')}</text>
                `;
            }

            // Líneas y sombreado por serie
            let areasHtml = '';
            let linesHtml = '';
            let dotsHtml = '';

            activas.forEach((s) => {
                const pts = s.valores.map((v, idx) => ({ x: xCoord(idx), y: yCoord(v), v, idx }));
                const pathLine = construirCurvaSuave(pts);
                const pathArea = `${pathLine} L ${pts[pts.length - 1].x.toFixed(1)} ${(padT + plotH).toFixed(1)} L ${pts[0].x.toFixed(1)} ${(padT + plotH).toFixed(1)} Z`;

                areasHtml += `<path d="${pathArea}" fill="${s.hex}" fill-opacity="${activas.length === 1 ? '0.16' : '0.09'}"></path>`;
                linesHtml += `<path d="${pathLine}" fill="none" stroke="${s.hex}" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"></path>`;

                pts.forEach(p => {
                    const esSeleccionado = p.idx === indiceAnioSeleccionado;
                    dotsHtml += `
                        <circle class="b5-ts-dot" data-year-idx="${p.idx}" cx="${p.x.toFixed(1)}" cy="${p.y.toFixed(1)}" r="${esSeleccionado ? '6' : '4'}" fill="#FFFFFF" stroke="${s.hex}" stroke-width="${esSeleccionado ? '3.2' : '2.4'}" style="transition: r 0.15s ease;"></circle>
                    `;
                });
            });

            // Línea guía vertical en el año activo + etiquetas del eje X + franjas interactivas
            const xSel = xCoord(indiceAnioSeleccionado);
            let xAxisHtml = '';
            let hitAreasHtml = '';
            const stepW = aniosSerie.length > 1 ? plotW / (aniosSerie.length - 1) : plotW;

            aniosSerie.forEach((anio, idx) => {
                const x = xCoord(idx);
                const activo = idx === indiceAnioSeleccionado;
                xAxisHtml += `
                    <text class="b5-ts-xlabel" data-year-idx="${idx}" x="${x.toFixed(1)}" y="${H - 12}" text-anchor="middle" fill="${activo ? '#163072' : '#64748B'}" font-size="${activo ? '12' : '11'}" font-weight="${activo ? '800' : '600'}" style="cursor: pointer;">${escapeHTML(anio)}</text>
                `;
                const hitX = Math.max(padL, x - stepW / 2);
                const hitW = Math.min(stepW, W - padR - hitX);
                hitAreasHtml += `
                    <rect class="b5-ts-hit" data-year-idx="${idx}" x="${hitX.toFixed(1)}" y="${padT}" width="${Math.max(12, hitW).toFixed(1)}" height="${plotH + padB}" fill="transparent" style="cursor: pointer;"></rect>
                `;
            });

            const svgHtml = `
                <svg viewBox="0 0 ${W} ${H}" style="width: 100%; min-width: 640px; height: auto; display: block; user-select: none;">
                    ${gridHtml}
                    <line class="b5-ts-guide" x1="${xSel.toFixed(1)}" y1="${padT}" x2="${xSel.toFixed(1)}" y2="${padT + plotH}" stroke="rgba(22, 48, 114, 0.28)" stroke-width="1.5" stroke-dasharray="3 3"></line>
                    ${areasHtml}
                    ${linesHtml}
                    ${dotsHtml}
                    ${xAxisHtml}
                    ${hitAreasHtml}
                </svg>
            `;

            setSafeHTML(tsChartWrap, svgHtml);
            actualizarDetalleAnio(indiceAnioSeleccionado, activas);

            const seleccionarAnio = (nuevoIdx) => {
                if (nuevoIdx === indiceAnioSeleccionado || nuevoIdx < 0 || nuevoIdx >= aniosSerie.length) return;
                indiceAnioSeleccionado = nuevoIdx;
                const nuevaX = xCoord(indiceAnioSeleccionado);
                const guide = tsChartWrap.querySelector('.b5-ts-guide');
                if (guide) {
                    guide.setAttribute('x1', nuevaX.toFixed(1));
                    guide.setAttribute('x2', nuevaX.toFixed(1));
                }
                tsChartWrap.querySelectorAll('.b5-ts-dot').forEach(dot => {
                    const esSel = Number(dot.getAttribute('data-year-idx')) === indiceAnioSeleccionado;
                    dot.setAttribute('r', esSel ? '6' : '4');
                    dot.setAttribute('stroke-width', esSel ? '3.2' : '2.4');
                });
                tsChartWrap.querySelectorAll('.b5-ts-xlabel').forEach(lbl => {
                    const esSel = Number(lbl.getAttribute('data-year-idx')) === indiceAnioSeleccionado;
                    lbl.setAttribute('fill', esSel ? '#163072' : '#64748B');
                    lbl.setAttribute('font-weight', esSel ? '800' : '600');
                    lbl.setAttribute('font-size', esSel ? '12' : '11');
                });
                actualizarDetalleAnio(indiceAnioSeleccionado, activas);
            };

            tsChartWrap.querySelectorAll('.b5-ts-hit').forEach(rect => {
                const idx = Number(rect.getAttribute('data-year-idx'));
                rect.addEventListener('mouseenter', () => seleccionarAnio(idx));
                rect.addEventListener('click', () => seleccionarAnio(idx));
            });
        };

        tsFilterBtns.forEach(btn => {
            btn.addEventListener('click', () => {
                filtroActivo = btn.getAttribute('data-ts-level') || 'todos';
                tsFilterBtns.forEach(b => b.classList.toggle('active', b === btn));
                renderSerieTiempo();
            });
        });

        renderSerieTiempo();
    }

    // 5. Nota de Fecha de Corte debajo del gráfico de Egresados (lee FECHA DE CORTE de la hoja)
    const b5Footnote = document.getElementById('b5-footnote');
    const fechaCorteB5 = textosInterfase['FECHA DE CORTE']?.h || '';
    if (b5Footnote && fechaCorteB5) {
        b5Footnote.replaceChildren();
        const etiquetaNota = document.createElement('strong');
        etiquetaNota.textContent = 'Nota: ';
        b5Footnote.append(etiquetaNota, document.createTextNode(`Corte al ${fechaCorteB5.toLowerCase()}.`));
        b5Footnote.hidden = false;
    }

    // 6. Tabla Modal de Egresados por Nivel, Centro Académico y Programa Educativo
    const tablaEgresados = document.getElementById('tablaEgresados');
    const searchEgresados = document.getElementById('b5-modal-search');
    const countEgresados = document.getElementById('b5-modal-count');

    if (tablaEgresados && egresadosPorCarrera.length > 0) {
        const theadEgr = tablaEgresados.querySelector('thead');
        const tbodyEgr = tablaEgresados.querySelector('tbody');
        const tfootEgr = tablaEgresados.querySelector('tfoot');
        const normalizarTexto = (txt) => String(txt || '')
            .normalize('NFD')
            .replace(/[\u0300-\u036f]/g, '')
            .toLowerCase();

        if (countEgresados) {
            const anioInicioEgr = aniosSerie[0] || '2010';
            countEgresados.textContent = fechaCorteB5
                ? `Histórico a partir de ${anioInicioEgr} al ${fechaCorteB5.toLowerCase()}`
                : `Histórico a partir de ${anioInicioEgr} a la fecha de corte`;
        }

        if (theadEgr) {
            const thAnios = aniosSerie.map(anio => `<th class="text-right">${escapeHTML(anio)}</th>`).join('');
            setSafeHTML(theadEgr, `
                <tr>
                    <th>NIVEL, CENTRO ACADÉMICO Y PROGRAMA EDUCATIVO</th>
                    <th class="text-right col-total">TOTAL</th>
                    ${thAnios}
                </tr>
            `);
        }

        const sumarValores = (items) => {
            const porAnio = new Array(aniosSerie.length).fill(0);
            let total = 0;
            items.forEach(item => {
                total += item.total;
                item.valores.forEach((v, idx) => {
                    porAnio[idx] += v;
                });
            });
            return { total, porAnio };
        };

        const renderTablaEgresados = (filtro = '') => {
            if (!tbodyEgr) return;
            const q = normalizarTexto(filtro.trim());
            const filtrados = q
                ? egresadosPorCarrera.filter(item =>
                    normalizarTexto(item.carrera).includes(q) ||
                    normalizarTexto(item.centro).includes(q) ||
                    normalizarTexto(item.nivel).includes(q)
                )
                : egresadosPorCarrera;

            if (filtrados.length === 0) {
                const colSpan = 2 + aniosSerie.length;
                setSafeHTML(tbodyEgr, `
                    <tr>
                        <td colspan="${colSpan}" style="text-align:center; padding: 28px; color: var(--text-secondary);">
                            No se encontraron programas educativos que coincidan con "${escapeHTML(filtro.trim())}".
                        </td>
                    </tr>
                `);
                if (tfootEgr) setSafeHTML(tfootEgr, '');
                return;
            }

            // Agrupar manteniendo el orden: Nivel -> Centro -> Carreras
            const mapaNiveles = new Map();
            filtrados.forEach(item => {
                if (!mapaNiveles.has(item.nivel)) {
                    mapaNiveles.set(item.nivel, new Map());
                }
                const mapaCentros = mapaNiveles.get(item.nivel);
                if (!mapaCentros.has(item.centro)) {
                    mapaCentros.set(item.centro, []);
                }
                mapaCentros.get(item.centro).push(item);
            });

            const expandirPorDefecto = Boolean(q);
            let htmlTabla = '';
            let grupoCentro = -1;

            mapaNiveles.forEach((mapaCentros, nivelNombre) => {
                const itemsNivel = Array.from(mapaCentros.values()).flat();
                const subNivel = sumarValores(itemsNivel);
                const colsNivel = subNivel.porAnio.map(v => `<td class="text-right">${v.toLocaleString('es-MX')}</td>`).join('');
                htmlTabla += `<tr class="row-level"><td>${escapeHTML(nivelNombre.toUpperCase())}</td><td class="text-right col-total">${subNivel.total.toLocaleString('es-MX')}</td>${colsNivel}</tr>`;

                mapaCentros.forEach((carrerasCentro, centroNombre) => {
                    grupoCentro++;
                    const subCentro = sumarValores(carrerasCentro);
                    const colsCentro = subCentro.porAnio.map(v => `<td class="text-right">${v.toLocaleString('es-MX')}</td>`).join('');
                    htmlTabla += `<tr class="row-center" data-center-group="${grupoCentro}" tabindex="0" role="button" aria-expanded="${expandirPorDefecto ? 'true' : 'false'}" aria-label="Desglosar programas educativos de ${escapeHTML(centroNombre)}"><td><span class="center-cell"><span class="center-toggle" aria-hidden="true"></span><span class="center-icon" aria-hidden="true"></span><span class="center-name">${escapeHTML(centroNombre)}</span></span></td><td class="text-right col-total">${subCentro.total.toLocaleString('es-MX')}</td>${colsCentro}</tr>`;

                    carrerasCentro.forEach((c, idx) => {
                        const isLastCareer = idx === carrerasCentro.length - 1;
                        const colsCarrera = c.valores.map(v => `<td class="text-right">${v.toLocaleString('es-MX')}</td>`).join('');
                        htmlTabla += `<tr class="row-career${expandirPorDefecto ? '' : ' is-collapsed'}${isLastCareer ? ' is-last-career' : ''}" data-center-detail="${grupoCentro}"><td><span class="career-cell"><span class="career-icon" aria-hidden="true"></span><span class="career-name">${escapeHTML(c.carrera || 'NA')}</span></span></td><td class="text-right col-total">${c.total.toLocaleString('es-MX')}</td>${colsCarrera}</tr>`;
                    });
                });
            });

            setSafeHTML(tbodyEgr, htmlTabla);

            if (tfootEgr) {
                const granTotal = sumarValores(filtrados);
                const colsGranTotal = granTotal.porAnio.map(v => `<td class="text-right">${v.toLocaleString('es-MX')}</td>`).join('');
                setSafeHTML(tfootEgr, `
                    <tr class="row-grand-total">
                        <td>GRAN TOTAL</td>
                        <td class="text-right col-total">${granTotal.total.toLocaleString('es-MX')}</td>
                        ${colsGranTotal}
                    </tr>
                `);
            }

            const toggleCentro = row => {
                const expanded = row.getAttribute('aria-expanded') === 'true';
                row.setAttribute('aria-expanded', String(!expanded));
                tbodyEgr.querySelectorAll(`[data-center-detail="${row.dataset.centerGroup}"]`).forEach(detail => {
                    detail.classList.toggle('is-collapsed', expanded);
                });
            };

            tbodyEgr.querySelectorAll('.row-center').forEach(row => {
                row.addEventListener('click', () => toggleCentro(row));
                row.addEventListener('keydown', event => {
                    if (event.key === 'Enter' || event.key === ' ') {
                        event.preventDefault();
                        toggleCentro(row);
                    }
                });
            });
        };

        renderTablaEgresados();

        if (searchEgresados) {
            searchEgresados.addEventListener('input', (e) => {
                renderTablaEgresados(e.target.value);
            });
        }
    }

    // =========================================================================
    // DETONADOR DE ANIMACIONES
    // =========================================================================
    setTimeout(() => {
        const cardsContainer = document.getElementById('bloque-05-cards');
        if(!cardsContainer) return;

        cardsContainer.querySelectorAll('.counter').forEach(c => {
        const target = parseFloat(c.getAttribute('data-target') || 0);
        animarDato(c, target);
        });

        cardsContainer.querySelectorAll('.progress-fill').forEach(f => {
        const val = parseFloat(f.getAttribute('data-value') || 0);
        const tot = parseFloat(f.getAttribute('data-total') || 1);
        if(tot > 0) f.style.width = (val / tot * 100) + '%';
        });

        cardsContainer.querySelectorAll('.donut-segment').forEach(seg => { 
        seg.style.strokeDasharray = seg.getAttribute('data-dash'); 
        });
    }, 50);

    })
    .catch(error => {
    console.error('Detalle del error en Bloque 05:', error);
    });
});

// =========================================================================
// AUTOMATIZACIÓN BLOQUE 06: PERSONAL ACADÉMICO
// =========================================================================
window.addEventListener('DOMContentLoaded', () => {
fetchSheetData('06_Personal_Academico').then(data => {
    
    let textosInterfase = {};
    let contratacion = [];
    let sniiGen = { mujeres: 0, hombres: 0, noBinario: 0 };
    let sniiNivel = [];
    let prodepGen = { mujeres: 0, hombres: 0, noBinario: 0 };
    let cuerpos = {};
    let sniiPorCentro = {};

    const normalizarClaveB6 = (txt) => String(txt || '')
        .normalize('NFD')
        .replace(/[\u0300-\u036f]/g, '')
        .toLowerCase()
        .replace(/\s+/g, ' ')
        .trim();

    const accumulateGender = (target, ind, mujeres, hombres, noBinario, val) => {
        const indLower = ind.toLowerCase();
        if (indLower === 'mujeres') target.mujeres += val;
        else if (indLower === 'hombres') target.hombres += val;
        else if (indLower === 'no binario') target.noBinario += val;
        else {
            target.mujeres += mujeres;
            target.hombres += hombres;
            target.noBinario += noBinario;
        }
    };

    for (let i = 0; i < data.length; i++) {
        const row = data[i];
        if (!row || row.length === 0) continue;

        // Textos de configuración (Col G, H e I)
        const keyTexto = (row[6] || '').trim();
        if (keyTexto) {
            textosInterfase[keyTexto] = { h: (row[7] || '').trim(), i: (row[8] || '').trim() };
        }

        // Tabla izquierda (Cols A-E: Categoría, Indicador, Mujer, Hombre, No binario)
        const cat = (row[0] || '').trim();
        const ind = (row[1] || '').trim();
        const mujeres = cleanNum(row[2]);
        const hombres = cleanNum(row[3]);
        const noBinario = cleanNum(row[4]);
        const val = mujeres + hombres + noBinario;

        if (cat && cat !== 'Categoría') {
            if (cat === 'Tipo de Contratación') {
                contratacion.push({ nombre: ind, mujeres, hombres, noBinario, valor: val });
            }
            else if (cat === 'Investigadores (SNII)' || cat === 'Investigadores (SNII) - Género') {
                accumulateGender(sniiGen, ind, mujeres, hombres, noBinario, val);
            }
            else if (cat === 'Investigadores (SNII) - Nivel') {
                sniiNivel.push({ nombre: ind, mujeres, hombres, noBinario, valor: val });
            }
            else if (cat === 'Perfil PRODEP') {
                accumulateGender(prodepGen, ind, mujeres, hombres, noBinario, val);
            }
            else if (normalizarClaveB6(cat) === 'cuerpos academicos') {
                const keyCa = normalizarClaveB6(ind);
                if (keyCa) cuerpos[keyCa] = val;
            }
        }

        // Tabla derecha: SNII por Centro (Cols K-P: Categoría, Centro, Departamento, Mujer, Hombre, No binario)
        const catCentro = (row[10] || '').trim();
        if (catCentro === 'SNII por Centro') {
            const centro = (row[11] || '').trim();
            const departamento = (row[12] || '').trim();
            const cMujeres = cleanNum(row[13]);
            const cHombres = cleanNum(row[14]);
            const cNoBinario = cleanNum(row[15]);
            const investigadores = cMujeres + cHombres + cNoBinario;
            if (centro && departamento) {
                if (!sniiPorCentro[centro]) sniiPorCentro[centro] = [];
                sniiPorCentro[centro].push({
                    nombre: departamento,
                    mujeres: cMujeres,
                    hombres: cHombres,
                    noBinario: cNoBinario,
                    valor: investigadores
                });
            }
        }
    }

    const b6 = document.getElementById('bloque-06-cards');
    if (!b6) return;

    function buildGenderPictogram(idPrefix, mujeres, hombres, noBinario, compact = false) {
        const total = mujeres + hombres + noBinario;
        if (total <= 0) return '';
        const pctH = ((hombres / total) * 100).toFixed(1);
        const pctM = ((mujeres / total) * 100).toFixed(1);
        const pctNB = ((noBinario / total) * 100).toFixed(1);
        const manPath = 'M28 52 C28 46, 34 44, 50 44 C66 44, 72 46, 72 52 L78 92 C78 96, 74 98, 70 96 L66 74 L66 188 C66 194, 56 194, 56 188 L56 112 L44 112 L44 188 C44 194, 34 194, 34 188 L34 74 L30 96 C26 98, 22 96, 22 92 Z';
        const womanPath = 'M30 52 C30 46, 36 44, 50 44 C64 44, 70 46, 70 52 L76 92 C76 96, 72 98, 68 96 L64 74 L74 130 C75 134, 71 136, 68 136 L58 136 L58 188 C58 194, 42 194, 42 188 L42 136 L32 136 C29 136, 25 134, 26 130 L36 74 L32 96 C28 98, 24 96, 24 92 Z';
        const renderSilueta = (clipId, pathD, colorVar, bgRgba, count, pct, label) => `
            <div class="b6-pictogram-col">
                <div class="b6-pictogram-num counter" style="color: ${colorVar};" data-target="${count}">0</div>
                <svg viewBox="0 0 100 200" class="b6-pictogram-svg" aria-hidden="true">
                    <defs>
                        <clipPath id="${clipId}">
                            <circle cx="50" cy="24" r="16" />
                            <path d="${pathD}" />
                        </clipPath>
                    </defs>
                    <g clip-path="url(#${clipId})">
                        <rect x="0" y="0" width="100" height="200" fill="${bgRgba}" />
                        <rect class="liquid-fill-rect" data-fill-pct="${pct}" x="0" y="200" width="100" height="0" fill="${colorVar}" />
                    </g>
                    <circle cx="50" cy="24" r="16" fill="none" stroke="${colorVar}" stroke-width="3" opacity="0.6" />
                    <path d="${pathD}" fill="none" stroke="${colorVar}" stroke-width="3" opacity="0.6" />
                </svg>
                <div class="b6-pictogram-pct">${pct}% <span>${label}</span></div>
            </div>`;
        return `
            <div class="b6-pictogram-box${compact ? ' is-compact' : ''}">
                ${renderSilueta(`clipMan-${idPrefix}`, manPath, 'var(--color-men)', 'rgba(140, 163, 204, 0.2)', hombres, pctH, 'Hombres')}
                ${renderSilueta(`clipWoman-${idPrefix}`, womanPath, 'var(--color-women)', 'rgba(186, 156, 198, 0.2)', mujeres, pctM, 'Mujeres')}
                ${noBinario > 0 ? renderSilueta(`clipNb-${idPrefix}`, manPath, 'var(--uaa-teal)', 'rgba(21, 96, 130, 0.2)', noBinario, pctNB, 'No binario') : ''}
            </div>`;
    }

    function buildGenderLegend(includeNb) {
        return `
            <span class="b6-gender-legend-item"><span class="b6-gender-dot is-women"></span>Mujer</span>
            <span class="b6-gender-legend-item"><span class="b6-gender-dot is-men"></span>Hombre</span>
            ${includeNb ? '<span class="b6-gender-legend-item"><span class="b6-gender-dot is-nb"></span>No binario</span>' : ''}`;
    }

    // 1. Textos Generales
    if (textosInterfase['PRIMERA LÍNEA']) document.getElementById('b6-tag-text').innerText = textosInterfase['PRIMERA LÍNEA'].h;
    if (textosInterfase['LÍNEA PRINCIPAL']) document.getElementById('b6-title').innerText = textosInterfase['LÍNEA PRINCIPAL'].h;
    
    if (textosInterfase['INTRODUCCIÓN']) {
        let intro = textosInterfase['INTRODUCCIÓN'].h;
        if (textosInterfase['INTRODUCCIÓN'].i) intro += ` <strong>${textosInterfase['INTRODUCCIÓN'].i}</strong>.`;
        setSafeHTML(document.getElementById('b6-lead'), intro);
    }
    if (textosInterfase['FECHA DE CORTE']) document.getElementById('b6-date').innerText = `Corte al ${textosInterfase['FECHA DE CORTE'].h.toLowerCase()}`;

    // 2. Tarjeta 1: Plantilla Total
    if (textosInterfase['TARJETA 1 PRIMERA LÍNEA']) document.getElementById('b6-t1-tag').innerText = textosInterfase['TARJETA 1 PRIMERA LÍNEA'].h;
    if (textosInterfase['TARJETA 1 SECUNDARIA']) document.getElementById('b6-t1-desc').innerText = textosInterfase['TARJETA 1 SECUNDARIA'].h;

    let totalPlantilla = contratacion.reduce((sum, item) => sum + item.valor, 0);
    let totalMujeresPlantilla = contratacion.reduce((sum, item) => sum + item.mujeres, 0);
    let totalHombresPlantilla = contratacion.reduce((sum, item) => sum + item.hombres, 0);
    let totalNbPlantilla = contratacion.reduce((sum, item) => sum + item.noBinario, 0);
    let tecnicosAc = contratacion.find(c => c.nombre.includes('Técnicos'))?.valor || 0;
    let profesores = totalPlantilla - tecnicosAc;

    document.getElementById('b6-total-plantilla').setAttribute('data-target', totalPlantilla);
    setSafeHTML(document.getElementById('b6-plantilla-texto'), `Conformado por <strong>${profesores.toLocaleString('es-MX')} profesores</strong> de distintas dedicaciones y <strong>${tecnicosAc.toLocaleString('es-MX')} Técnicos Académicos</strong> especializados.`);

    const plantillaGeneroEl = document.getElementById('b6-plantilla-genero');
    if (plantillaGeneroEl && totalPlantilla > 0) {
        setSafeHTML(plantillaGeneroEl, buildGenderPictogram('b6-plantilla', totalMujeresPlantilla, totalHombresPlantilla, totalNbPlantilla, true));
    }

    // 3. Tarjeta 2: Tipos de Contratación (Barras apiladas por género)
    if (textosInterfase['TARJETA 2 PRIMERA LÍNEA']) document.getElementById('b6-t2-tag').innerText = textosInterfase['TARJETA 2 PRIMERA LÍNEA'].h;

    const legendContratacionEl = document.getElementById('b6-contratacion-legend');
    if (legendContratacionEl) {
        setSafeHTML(legendContratacionEl, buildGenderLegend(totalNbPlantilla > 0));
    }

    let htmlContratacion = '';
    contratacion.forEach(c => {
        const pct = totalPlantilla > 0 ? (c.valor / totalPlantilla) * 100 : 0;
        const pctM = totalPlantilla > 0 ? (c.mujeres / totalPlantilla) * 100 : 0;
        const pctH = totalPlantilla > 0 ? (c.hombres / totalPlantilla) * 100 : 0;
        const pctNB = totalPlantilla > 0 ? (c.noBinario / totalPlantilla) * 100 : 0;
        const shareM = c.valor > 0 ? ((c.mujeres / c.valor) * 100).toFixed(1) : '0.0';
        const shareH = c.valor > 0 ? ((c.hombres / c.valor) * 100).toFixed(1) : '0.0';
        const shareNB = c.valor > 0 ? ((c.noBinario / c.valor) * 100).toFixed(1) : '0.0';
        htmlContratacion += `
        <div class="bar-item">
            <div class="bar-labels"><span class="bar-name">${escapeHTML(c.nombre)} (${c.valor.toLocaleString('es-MX')})</span><span class="bar-value">${pct.toFixed(1)}%</span></div>
            <div class="progress-track b6-stacked-track">
                <div class="progress-fill" style="width: 0%; background: var(--color-women);" data-percent="${pctM.toFixed(2)}%" title="Mujeres: ${c.mujeres.toLocaleString('es-MX')}"></div>
                <div class="progress-fill" style="width: 0%; background: var(--color-men);" data-percent="${pctH.toFixed(2)}%" title="Hombres: ${c.hombres.toLocaleString('es-MX')}"></div>
                ${c.noBinario > 0 ? `<div class="progress-fill" style="width: 0%; background: var(--uaa-teal);" data-percent="${pctNB.toFixed(2)}%" title="No binario: ${c.noBinario.toLocaleString('es-MX')}"></div>` : ''}
            </div>
            <div class="b6-bar-subgender">
                <span><i class="b6-gender-dot is-women"></i>${c.mujeres.toLocaleString('es-MX')} M (${shareM}%)</span>
                <span><i class="b6-gender-dot is-men"></i>${c.hombres.toLocaleString('es-MX')} H (${shareH}%)</span>
                ${c.noBinario > 0 ? `<span><i class="b6-gender-dot is-nb"></i>${c.noBinario.toLocaleString('es-MX')} NB (${shareNB}%)</span>` : ''}
            </div>
        </div>`;
    });
    setSafeHTML(document.getElementById('b6-bars-contratacion'), htmlContratacion);

    // 4. Tarjeta 3: SNII
    if (textosInterfase['TARJETA 3 PRIMERA LÍNEA']) document.getElementById('b6-t3-tag').innerText = textosInterfase['TARJETA 3 PRIMERA LÍNEA'].h;
    if (textosInterfase['TARJETA 3 SECUNDARIA']) document.getElementById('b6-t3-sec').innerText = textosInterfase['TARJETA 3 SECUNDARIA'].h;
    
    let totalSnii = sniiNivel.reduce((sum, item) => sum + item.valor, 0);
    document.getElementById('b6-snii-total').setAttribute('data-target', totalSnii);
    setSafeHTML(document.getElementById('b6-snii-genero-bar'), buildGenderPictogram('b6-snii', sniiGen.mujeres, sniiGen.hombres, sniiGen.noBinario, true));
    setSafeHTML(document.getElementById('b6-snii-texto'), `Profesores con distinción SNII (<strong>${sniiGen.mujeres.toLocaleString('es-MX')} mujeres</strong>, <strong>${sniiGen.hombres.toLocaleString('es-MX')} hombres</strong>${sniiGen.noBinario > 0 ? ` y <strong>${sniiGen.noBinario.toLocaleString('es-MX')} personas no binarias</strong>` : ''}).`);

    const sniiNivelTieneGenero = sniiNivel.some(n => n.hombres > 0 || n.noBinario > 0);
    const totalNbSniiNivel = sniiNivel.reduce((sum, n) => sum + n.noBinario, 0);
    let htmlSnii = sniiNivelTieneGenero
        ? `<div class="b6-gender-legend" style="margin-bottom: 6px;">${buildGenderLegend(totalNbSniiNivel > 0)}</div>`
        : '';
    sniiNivel.forEach(n => {
        if (sniiNivelTieneGenero) {
            const pctM = totalSnii > 0 ? (n.mujeres / totalSnii) * 100 : 0;
            const pctH = totalSnii > 0 ? (n.hombres / totalSnii) * 100 : 0;
            const pctNB = totalSnii > 0 ? (n.noBinario / totalSnii) * 100 : 0;
            const shareM = n.valor > 0 ? ((n.mujeres / n.valor) * 100).toFixed(1) : '0.0';
            const shareH = n.valor > 0 ? ((n.hombres / n.valor) * 100).toFixed(1) : '0.0';
            const shareNB = n.valor > 0 ? ((n.noBinario / n.valor) * 100).toFixed(1) : '0.0';
            htmlSnii += `
            <div class="breakdown-item">
                <div class="breakdown-header"><span class="breakdown-label">${escapeHTML(n.nombre)}</span><span class="breakdown-val counter" data-target="${n.valor}">0</span></div>
                <div class="progress-track b6-stacked-track">
                    <div class="progress-fill" style="width: 0%; background: var(--color-women);" data-percent="${pctM.toFixed(2)}%" title="Mujeres: ${n.mujeres.toLocaleString('es-MX')}"></div>
                    <div class="progress-fill" style="width: 0%; background: var(--color-men);" data-percent="${pctH.toFixed(2)}%" title="Hombres: ${n.hombres.toLocaleString('es-MX')}"></div>
                    ${n.noBinario > 0 ? `<div class="progress-fill" style="width: 0%; background: var(--uaa-teal);" data-percent="${pctNB.toFixed(2)}%" title="No binario: ${n.noBinario.toLocaleString('es-MX')}"></div>` : ''}
                </div>
                <div class="b6-bar-subgender">
                    <span><i class="b6-gender-dot is-women"></i>${n.mujeres.toLocaleString('es-MX')} M (${shareM}%)</span>
                    <span><i class="b6-gender-dot is-men"></i>${n.hombres.toLocaleString('es-MX')} H (${shareH}%)</span>
                    ${n.noBinario > 0 ? `<span><i class="b6-gender-dot is-nb"></i>${n.noBinario.toLocaleString('es-MX')} NB (${shareNB}%)</span>` : ''}
                </div>
            </div>`;
        } else {
            htmlSnii += `
            <div class="breakdown-item">
                <div class="breakdown-header"><span class="breakdown-label">${escapeHTML(n.nombre)}</span><span class="breakdown-val counter" data-target="${n.valor}">0</span></div>
                <div class="progress-track"><div class="progress-fill" data-value="${n.valor}" data-total="${totalSnii}" style="background: #565D6D; width: 0%;"></div></div>
            </div>`;
        }
    });
    setSafeHTML(document.getElementById('b6-snii-breakdown'), htmlSnii);

    // 5. Tarjeta 4: PRODEP
    if (textosInterfase['TARJETA 4 PRIMERA LÍNEA']) document.getElementById('b6-t4-tag').innerText = textosInterfase['TARJETA 4 PRIMERA LÍNEA'].h;
    if (textosInterfase['TARJETA 4 SECUNDARIA']) document.getElementById('b6-t4-sec').innerText = textosInterfase['TARJETA 4 SECUNDARIA'].h;

    let totalProdep = prodepGen.mujeres + prodepGen.hombres + prodepGen.noBinario;
    document.getElementById('b6-prodep-total').setAttribute('data-target', totalProdep);
    setSafeHTML(document.getElementById('b6-prodep-genero-bar'), buildGenderPictogram('b6-prodep', prodepGen.mujeres, prodepGen.hombres, prodepGen.noBinario, true));
    setSafeHTML(document.getElementById('b6-prodep-texto'), `Fortalecimiento de las funciones sustantivas de la institución, integrado por <strong>${prodepGen.mujeres.toLocaleString('es-MX')} mujeres</strong>, <strong>${prodepGen.hombres.toLocaleString('es-MX')} hombres</strong>${prodepGen.noBinario > 0 ? ` y <strong>${prodepGen.noBinario.toLocaleString('es-MX')} personas no binarias</strong>` : ''} con reconocimiento vigente.`);

    // 5. Gráfico interactivo de investigadores SNII por centro o departamento
    const centroContainer = document.getElementById('b6-snii-distribucion');
    const centroTitulo = document.getElementById('b6-snii-distribucion-subtitulo');
    const centroResumen = document.getElementById('b6-snii-distribucion-resumen');
    const centroBotones = document.querySelectorAll('[data-snii-group]');
    const listaCentros = Object.entries(sniiPorCentro);
    const registrosSnii = listaCentros.flatMap(([centro, departamentos]) =>
        departamentos.map(d => ({
            centro,
            departamento: d.nombre,
            mujeres: d.mujeres,
            hombres: d.hombres,
            noBinario: d.noBinario,
            valor: d.valor
        }))
    );
    const totalInvestigadoresPorCentro = listaCentros.reduce((total, [, departamentos]) =>
        total + departamentos.reduce((subtotal, d) => subtotal + d.valor, 0), 0
    );
    const totalNbSniiCentros = registrosSnii.reduce((sum, r) => sum + r.noBinario, 0);

    function iconoCentro(nombre) {
        const texto = nombre.normalize('NFD').replace(/[\u0300-\u036f]/g, '').toLowerCase();
        let dibujo = '<path d="M4 20h16M6 20V8l6-4 6 4v12M9 10h1m4 0h1m-6 4h1m4 0h1m-5 6v-4h2v4"/>';
        if (texto.includes('basica')) dibujo = '<path d="M9 3h6m-5 0v6l-5 9a2 2 0 0 0 2 3h10a2 2 0 0 0 2-3l-5-9V3M8 15h8M10 18h.01M14 17h.01"/>';
        else if (texto.includes('social') || texto.includes('humanidad')) dibujo = '<circle cx="9" cy="8" r="3"/><path d="M3 20v-2a6 6 0 0 1 12 0v2M16 5a3 3 0 0 1 0 6m2 3a5 5 0 0 1 3 5v1"/>';
        else if (texto.includes('econom') || texto.includes('administr')) dibujo = '<path d="M4 20h16M6 16h3v4H6zm5-7h3v11h-3zm5-5h3v16h-3z"/>';
        else if (texto.includes('diseno') || texto.includes('construccion')) dibujo = '<path d="M3 3v18h18L3 3Z"/><path d="M7 11v6h6l-6-6Z"/><path d="M3 7h2M3 11h1.5M3 15h2M7 21v-2M11 21v-1.5M15 21v-2"/>';
        else if (texto.includes('agropecuaria')) dibujo = '<path d="M20 4C11 4 5 7 5 14a6 6 0 0 0 6 6c7 0 9-7 9-16ZM4 21l9-9m-3 3-1-4m4 1 4 1"/>';
        else if (texto.includes('salud')) dibujo = '<path d="M7 2H5a1 1 0 0 0-1 1v5a5 5 0 0 0 10 0V3a1 1 0 0 0-1-1h-2M7 1.5v2M11 1.5v2M9 13v3.5a4.5 4.5 0 0 0 9 0v-3"/><circle cx="18" cy="11" r="2.5"/><circle cx="18" cy="11" r="0.6" fill="currentColor"/>';
        else if (texto.includes('ingenier')) dibujo = '<path d="m12 3 2 2.1 3-.2.9 2.8 2.7 1.4-.7 2.9.7 2.9-2.7 1.4-.9 2.8-3-.2L12 21l-2-2.1-3 .2-.9-2.8-2.7-1.4.7-2.9-.7-2.9 2.7-1.4.9-2.8 3 .2L12 3Z"/><circle cx="12" cy="12" r="3"/>';
        else if (texto.includes('empresarial')) dibujo = '<path d="M3 21h18M5 21V5a1 1 0 0 1 1-1h8a1 1 0 0 1 1 1v16M15 21V10a1 1 0 0 1 1-1h3a1 1 0 0 1 1 1v11M8 8h1M11 8h1M8 11.5h1M11 11.5h1M8 15h1M11 15h1M17.2 13h.8M17.2 16.5h.8M9 21v-3h2v3"/>';
        else if (texto.includes('educacion')) dibujo = '<path d="m2 9 10-5 10 5-10 5L2 9Zm4 3v5c4 3 8 3 12 0v-5m4-3v7"/>';
        else if (texto.includes('artes') || texto.includes('cultura')) dibujo = '<path d="M3 5.5c3.2-1.2 6.2-.5 9 1.1v7.1c0 3.1-1.8 5.6-5 7.3-2.7-1.7-4-4-4-7V5.5Z"/><path d="M12 7.2c2.8-1.8 5.8-2.5 9-1.7V14c0 3-1.3 5.3-4 7-2.6-1.4-4.2-3.3-4.8-5.7"/><ellipse cx="7" cy="11" rx="1" ry="1.3"/><ellipse cx="11" cy="11" rx="1" ry="1.3"/><path d="M6.5 15c1.5 1.2 3 1.2 4.5 0m3.2-3.8c.6-.8 1.5-.8 2.1 0m2.3 0c.6-.8 1.5-.8 2.1 0m-5.2 4.6c1.5-1.2 3-1.2 4.5 0"/>';
        return `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${dibujo}</svg>`;
    }

    function renderDistribucionSnii(agrupacion) {
        if (!centroContainer) return;
        const etiquetaTitulo = agrupacion === 'departamento'
            ? 'Agrupación por departamento'
            : 'Agrupación por centro y departamento';

        if (centroTitulo) centroTitulo.textContent = etiquetaTitulo;
        centroBotones.forEach(boton => {
            const activo = boton.dataset.sniiGroup === agrupacion;
            boton.classList.toggle('is-active', activo);
            boton.setAttribute('aria-pressed', String(activo));
        });

        if (!registrosSnii.length) {
            setSafeHTML(centroContainer, '<p class="metric-subtext">No hay datos de distribución disponibles.</p>');
            return;
        }

        const generarFila = (etiqueta, valor, barPct, porcentajeTotal, etiquetaVisual, clase = '', desglose = null) => {
            const mujeres = desglose?.mujeres || 0;
            const hombres = desglose?.hombres || 0;
            const noBinario = desglose?.noBinario || 0;
            const sumaGen = mujeres + hombres + noBinario;
            const barHtml = sumaGen > 0
                ? `<div class="snii-chart-bar-seg is-women" style="width:${(barPct * (mujeres / sumaGen)).toFixed(2)}%" title="Mujeres: ${mujeres}"></div>` +
                  `<div class="snii-chart-bar-seg is-men" style="width:${(barPct * (hombres / sumaGen)).toFixed(2)}%" title="Hombres: ${hombres}"></div>` +
                  (noBinario > 0 ? `<div class="snii-chart-bar-seg is-nb" style="width:${(barPct * (noBinario / sumaGen)).toFixed(2)}%" title="No binario: ${noBinario}"></div>` : '')
                : `<div class="snii-chart-bar" style="width:${barPct.toFixed(2)}%"></div>`;
            const ariaDesc = sumaGen > 0
                ? `${escapeHTML(etiqueta)}: ${valor.toLocaleString('es-MX')} investigadores (${mujeres} mujeres, ${hombres} hombres${noBinario > 0 ? `, ${noBinario} no binario` : ''})`
                : `${escapeHTML(etiqueta)}: ${valor.toLocaleString('es-MX')} investigadores`;
            return `
            <div class="snii-chart-row ${clase}">
                <div class="snii-chart-labels">${etiquetaVisual}</div>
                <div class="snii-chart-track" role="img" aria-label="${ariaDesc}">
                    ${barHtml}
                </div>
                <div class="snii-chart-metrics"><span class="snii-chart-value">${valor.toLocaleString('es-MX')}</span><span class="snii-chart-percent">${porcentajeTotal.toFixed(1)}%</span></div>
            </div>`;
        };

        let html = '';
        const leyendaSnii = `<div class="b6-gender-legend" style="margin-bottom: 14px;">${buildGenderLegend(totalNbSniiCentros > 0)}</div>`;
        if (agrupacion === 'centro-departamento') {
            const centros = Object.entries(sniiPorCentro).map(([centro, departamentos]) => ({
                nombre: centro,
                departamentos: [...departamentos].sort((a, b) => b.valor - a.valor || a.nombre.localeCompare(b.nombre, 'es')),
                total: departamentos.reduce((sum, departamento) => sum + departamento.valor, 0),
                mujeres: departamentos.reduce((sum, departamento) => sum + departamento.mujeres, 0),
                hombres: departamentos.reduce((sum, departamento) => sum + departamento.hombres, 0),
                noBinario: departamentos.reduce((sum, departamento) => sum + departamento.noBinario, 0)
            })).sort((a, b) => b.total - a.total || a.nombre.localeCompare(b.nombre, 'es'));
            const maxCentro = Math.max(...centros.map(centro => centro.total), 0);
            const totalDepartamentos = Object.values(sniiPorCentro).reduce((sum, departamentos) => sum + departamentos.length, 0);
            if (centroResumen) centroResumen.textContent = `${totalInvestigadoresPorCentro.toLocaleString('es-MX')} investigadores en ${centros.length.toLocaleString('es-MX')} centros y ${totalDepartamentos.toLocaleString('es-MX')} departamentos`;

            html = leyendaSnii + centros.map(centro => {
                const etiquetaCentro = `<div class="snii-chart-center-trigger" role="button" tabindex="0" aria-expanded="false" data-center-toggle="${escapeHTML(centro.nombre)}"><span class="center-toggle" aria-hidden="true"></span><span class="snii-center-icon">${iconoCentro(centro.nombre)}</span><span class="snii-chart-label">${escapeHTML(centro.nombre)}</span></div>`;
                const filaCentro = generarFila(centro.nombre, centro.total, maxCentro > 0 ? centro.total / maxCentro * 100 : 0,
                    totalInvestigadoresPorCentro > 0 ? centro.total / totalInvestigadoresPorCentro * 100 : 0,
                    etiquetaCentro, 'snii-chart-parent-row', centro);
                const filasDepartamentos = centro.departamentos.map(departamento => `
                    <div class="snii-chart-department-row">
                        <span class="snii-department-name"><span class="snii-chart-label">${escapeHTML(departamento.nombre)}</span></span>
                        <span class="snii-department-count">${departamento.valor.toLocaleString('es-MX')}<span class="snii-dept-gender">(${departamento.mujeres} M · ${departamento.hombres} H${departamento.noBinario > 0 ? ` · ${departamento.noBinario} NB` : ''})</span></span>
                    </div>`).join('');
                const numDeptos = centro.departamentos.length;
                const txtInvestigadores = centro.total === 1 ? 'investigador' : 'investigadores';
                const txtDepartamentos = numDeptos === 1 ? 'departamento' : 'departamentos';
                const tarjetaResumen = `
                    <div class="snii-center-summary-card" aria-label="Resumen de ${escapeHTML(centro.nombre)}">
                        <div class="snii-summary-icon">${iconoCentro(centro.nombre)}</div>
                        <div class="snii-summary-block">
                            <span class="snii-summary-label">Total del centro</span>
                            <strong class="snii-summary-total">${centro.total.toLocaleString('es-MX')}</strong>
                            <span class="snii-summary-sub">${txtInvestigadores}</span>
                            <div class="snii-summary-gender">
                                <span><i class="b6-gender-dot is-women"></i> ${centro.mujeres} M</span>
                                <span><i class="b6-gender-dot is-men"></i> ${centro.hombres} H</span>
                                ${centro.noBinario > 0 ? `<span><i class="b6-gender-dot is-nb"></i> ${centro.noBinario} NB</span>` : ''}
                            </div>
                        </div>
                        <div class="snii-summary-divider" aria-hidden="true"></div>
                        <div class="snii-summary-block">
                            <strong class="snii-summary-deptos">${numDeptos.toLocaleString('es-MX')}</strong>
                            <span class="snii-summary-sub">${txtDepartamentos}</span>
                        </div>
                    </div>`;
                return `<div class="snii-chart-center-group">${filaCentro}<div class="snii-chart-departments is-collapsed"><div class="snii-departments-list">${filasDepartamentos}</div>${tarjetaResumen}</div></div>`;
            }).join('');
        } else {
            const grupos = new Map();
            registrosSnii.forEach(registro => {
                const etiqueta = registro.departamento;
                const actual = grupos.get(etiqueta) || { valor: 0, mujeres: 0, hombres: 0, noBinario: 0, centros: new Set() };
                actual.valor += registro.valor;
                actual.mujeres += registro.mujeres;
                actual.hombres += registro.hombres;
                actual.noBinario += registro.noBinario;
                if (registro.centro) actual.centros.add(registro.centro);
                grupos.set(etiqueta, actual);
            });
            const datos = [...grupos.entries()].sort((a, b) => b[1].valor - a[1].valor || a[0].localeCompare(b[0], 'es'));
            const valorMaximo = Math.max(...datos.map(([, info]) => info.valor), 0);
            if (centroResumen) centroResumen.textContent = `${totalInvestigadoresPorCentro.toLocaleString('es-MX')} investigadores en ${datos.length.toLocaleString('es-MX')} departamentos`;

            html = leyendaSnii + datos.map(([etiqueta, info]) => {
                const { valor, centros } = info;
                const listaCentrosDepto = [...centros];
                const centroPrincipal = listaCentrosDepto[0] || '';
                const textoCentro = listaCentrosDepto.join(' • ');
                const porcentajeTotal = totalInvestigadoresPorCentro > 0 ? (valor / totalInvestigadoresPorCentro) * 100 : 0;
                const tooltipCentro = textoCentro
                    ? `<span class="snii-dept-center-tooltip" role="tooltip"><span class="snii-tooltip-icon">${iconoCentro(centroPrincipal)}</span><span class="snii-tooltip-text"><span class="snii-tooltip-prefix">Centro:</span> ${escapeHTML(textoCentro)}</span></span>`
                    : '';
                const etiquetaVisual = `<span class="snii-department-name"><span class="snii-department-dot" aria-hidden="true"></span><span class="snii-chart-label">${escapeHTML(etiqueta)}</span><span class="snii-dept-gender">(${info.mujeres} M · ${info.hombres} H${info.noBinario > 0 ? ` · ${info.noBinario} NB` : ''})</span></span>${tooltipCentro}`;
                return generarFila(etiqueta, valor, valorMaximo > 0 ? valor / valorMaximo * 100 : 0,
                    porcentajeTotal, etiquetaVisual, 'snii-dept-flat-row', info);
            }).join('');
        }

        setSafeHTML(centroContainer, html);
        centroContainer.querySelectorAll('[data-center-toggle]').forEach(disparador => {
            const filaPadre = disparador.closest('.snii-chart-parent-row');
            const alternar = () => {
                const grupo = disparador.closest('.snii-chart-center-group');
                const departamentos = grupo?.querySelector('.snii-chart-departments');
                if (!departamentos) return;
                const expandido = departamentos.classList.toggle('is-expanded');
                departamentos.classList.toggle('is-collapsed', !expandido);
                grupo.classList.toggle('is-expanded', expandido);
                disparador.classList.toggle('is-expanded', expandido);
                disparador.setAttribute('aria-expanded', String(expandido));
            };
            (filaPadre || disparador).addEventListener('click', alternar);
            disparador.addEventListener('keydown', event => {
                if (event.key === 'Enter' || event.key === ' ') {
                    event.preventDefault();
                    alternar();
                }
            });
        });
    }

    centroBotones.forEach(boton => boton.addEventListener('click', () => {
        renderDistribucionSnii(boton.dataset.sniiGroup);
    }));
    renderDistribucionSnii('centro-departamento');

    // 6. Tarjeta 5: Cuerpos Académicos
    if (textosInterfase['TARJETA 5 PRIMERA LÍNEA']) document.getElementById('b6-t5-tag').innerText = textosInterfase['TARJETA 5 PRIMERA LÍNEA'].h;
    if (textosInterfase['TARJETA 5 SECUNDARIA']) document.getElementById('b6-t5-sec').innerText = textosInterfase['TARJETA 5 SECUNDARIA'].h;

    let consolidados = cuerpos['consolidados'] || 0;
    let consolidacion = cuerpos['en consolidacion'] || 0;
    let formacion = cuerpos['en formacion'] || 0;
    let miembrosAdscritos = cuerpos['miembros adscritos'];
    if (miembrosAdscritos === undefined) {
        const keyMiembros = Object.keys(cuerpos).find(k => k.includes('miembro') || k.includes('adscrit'));
        miembrosAdscritos = keyMiembros ? cuerpos[keyMiembros] : 0;
    }
    let vigentes = consolidados + consolidacion + formacion;

    document.getElementById('b6-ca-miembros').setAttribute('data-target', miembrosAdscritos);
    document.getElementById('b6-ca-consolidados').setAttribute('data-target', consolidados);
    document.getElementById('b6-ca-consolidacion').setAttribute('data-target', consolidacion);
    document.getElementById('b6-ca-formacion').setAttribute('data-target', formacion);
    document.getElementById('b6-ca-vigentes').setAttribute('data-target', vigentes);

    // =========================================================================
    // DETONADOR DE ANIMACIONES
    // =========================================================================
    setTimeout(() => {
        const cardsContainer = document.getElementById('bloque-06-cards');
        if(!cardsContainer) return;

        cardsContainer.querySelectorAll('.counter').forEach(c => {
        const target = parseFloat(c.getAttribute('data-target') || 0);
        animarDato(c, target);
        });

        cardsContainer.querySelectorAll('.progress-fill').forEach(f => {
        if (f.hasAttribute('data-percent')) {
            f.style.width = f.getAttribute('data-percent');
        } else {
            const val = parseFloat(f.getAttribute('data-value') || 0);
            const tot = parseFloat(f.getAttribute('data-total') || 1);
            if(tot > 0) f.style.width = (val / tot * 100) + '%';
        }
        });

        cardsContainer.querySelectorAll('.liquid-fill-rect[data-fill-pct]').forEach(rect => {
            const pct = parseFloat(rect.getAttribute('data-fill-pct') || 0);
            const fillH = (pct / 100) * 200;
            rect.setAttribute('height', fillH);
            rect.setAttribute('y', 200 - fillH);
        });
    }, 50);

    })
    .catch(error => {
    console.error('Detalle del error en Bloque 06:', error);
    });
});

// =========================================================================
// AUTOMATIZACIÓN BLOQUE 07: PROYECTOS DE INVESTIGACIÓN VIGENTES
// =========================================================================
window.addEventListener('DOMContentLoaded', () => {
fetchSheetData('07_Proyectos_Inv').then(data => {

    let textosInterfase = {};
    let totalProyectos = 0;
    let redColaboracion = 0;
    let formacionEstudiantil = 0;
    let impactoSocial = 0;

    for (let i = 0; i < data.length; i++) {
        const row = data[i];
        if (!row || row.length === 0) continue;

        // Mapeo Textos Naranjas (Col G y H)
        const keyTexto = (row[6] || '').trim();
        if (keyTexto) {
        textosInterfase[keyTexto] = { h: (row[7] || '').trim() };
        }

        // Mapeo Datos de Tabla (Col A y B)
        let indicador = (row[0] || '').trim();
        let valor = cleanNum(row[1]);

        if (indicador.includes('Total de Proyectos')) totalProyectos = valor;
        else if (indicador.includes('Red de Colaboración')) redColaboracion = valor;
        else if (indicador.includes('Formación Estudiantil')) formacionEstudiantil = valor;
        else if (indicador.includes('Impacto Social')) impactoSocial = valor;
    }

    const b7 = document.getElementById('bloque-07-cards');
    if (!b7) return;

    // 1. Textos Generales
    if (textosInterfase['PRIMERA LÍNEA']) document.getElementById('b7-tag-text').innerText = textosInterfase['PRIMERA LÍNEA'].h;
    if (textosInterfase['LÍNEA PRINCIPAL']) document.getElementById('b7-title').innerText = textosInterfase['LÍNEA PRINCIPAL'].h;
    if (textosInterfase['INTRODUCCIÓN']) document.getElementById('b7-lead').innerText = textosInterfase['INTRODUCCIÓN'].h;
    if (textosInterfase['FECHA DE CORTE']) document.getElementById('b7-date').innerText = `Corte al ${textosInterfase['FECHA DE CORTE'].h.toLowerCase()}`;

    // 2. Tarjeta Panorama General
    if (textosInterfase['TARJETA 1 PRIMERA LÍNEA']) document.getElementById('b7-t1-tag').innerText = textosInterfase['TARJETA 1 PRIMERA LÍNEA'].h;
    if (textosInterfase['TARJETA 1 SECUNDARIA']) document.getElementById('b7-t1-desc').innerText = textosInterfase['TARJETA 1 SECUNDARIA'].h;

    document.getElementById('b7-total-proyectos').setAttribute('data-target', totalProyectos);

    // 3. Tarjetas secundarias y cálculo autónomo de porcentajes
    document.getElementById('b7-red-num').setAttribute('data-target', redColaboracion);
    const pctRed = totalProyectos > 0 ? ((redColaboracion / totalProyectos) * 100).toFixed(1) : 0;
    document.getElementById('b7-red-pct').innerText = `${pctRed}%`;

    document.getElementById('b7-formacion-num').setAttribute('data-target', formacionEstudiantil);
    const pctFormacion = totalProyectos > 0 ? ((formacionEstudiantil / totalProyectos) * 100).toFixed(1) : 0;
    document.getElementById('b7-formacion-pct').innerText = `${pctFormacion}%`;

    document.getElementById('b7-impacto-num').setAttribute('data-target', impactoSocial);
    const pctImpacto = totalProyectos > 0 ? ((impactoSocial / totalProyectos) * 100).toFixed(1) : 0;
    document.getElementById('b7-impacto-pct').innerText = `${pctImpacto}%`;

    // =========================================================================
    // DETONADOR DE ANIMACIONES
    // =========================================================================
    setTimeout(() => {
        const cardsContainer = document.getElementById('bloque-07-cards');
        if(!cardsContainer) return;

        cardsContainer.querySelectorAll('.counter').forEach(c => {
        const target = parseFloat(c.getAttribute('data-target') || 0);
        animarDato(c, target);
        });
    }, 50);

    })
    .catch(error => {
    console.error('Detalle del error en Bloque 07:', error);
    });
});

// =========================================================================
// AUTOMATIZACIÓN BLOQUE 08: PUBLICACIONES CIENTÍFICAS
// =========================================================================
window.addEventListener('DOMContentLoaded', () => {
fetchSheetData('08_Publicaciones').then(data => {

    let textosInterfase = {};
    let publicaciones = [];
    let totalNacional = 0;
    let totalInternacional = 0;

    for (let i = 0; i < data.length; i++) {
        const row = data[i];
        if (!row || row.length === 0) continue;

        // Mapeo de Textos (Col G y H)
        const keyTexto = (row[6] || '').trim();
        if (keyTexto) {
        textosInterfase[keyTexto] = { h: (row[7] || '').trim() };
        }

        // Mapeo de Datos de la Tabla (Col A, B, C)
        let tipo = (row[0] || '').trim();
        let nac = cleanNum(row[1]);
        let inter = cleanNum(row[2]);

        if (tipo && tipo !== 'Tipo de Publicación') {
        let filaTotal = nac + inter;
        publicaciones.push({ tipo, nac, inter, filaTotal });
        
        // Acumuladores para el total final
        totalNacional += nac;
        totalInternacional += inter;
        }
    }

    const b8 = document.getElementById('bloque-08-cards');
    if (!b8) return;

    let granTotal = totalNacional + totalInternacional;

    // 1. Textos Generales
    if (textosInterfase['PRIMERA LÍNEA']) document.getElementById('b8-tag-text').innerText = textosInterfase['PRIMERA LÍNEA'].h;
    if (textosInterfase['LÍNEA PRINCIPAL']) document.getElementById('b8-title').innerText = textosInterfase['LÍNEA PRINCIPAL'].h;
    if (textosInterfase['INTRODUCCIÓN']) document.getElementById('b8-lead').innerText = textosInterfase['INTRODUCCIÓN'].h;
    if (textosInterfase['FECHA DE CORTE']) document.getElementById('b8-date').innerText = `Corte al ${textosInterfase['FECHA DE CORTE'].h.toLowerCase()}`;
    if (textosInterfase['TARJETA 1 PRIMERA LÍNEA']) document.getElementById('b8-t1-tag').innerText = textosInterfase['TARJETA 1 PRIMERA LÍNEA'].h;
    if (textosInterfase['TARJETA 1 SECUNDARIA']) document.getElementById('b8-t1-sec').innerText = textosInterfase['TARJETA 1 SECUNDARIA'].h;

    // 2. Métrica Principal
    document.getElementById('b8-total-pub').setAttribute('data-target', granTotal);

    // 3. Construir la Tabla Dinámica
    let htmlTabla = '';
    publicaciones.forEach((pub, index) => {
        // Si es la última fila antes del total, le ponemos la línea inferior gruesa de tu diseño original
        let estiloFila = (index === publicaciones.length - 1) ? 'style="border-bottom: 2px solid rgba(22,48,114,0.15);"' : '';

        htmlTabla += `
        <tr ${estiloFila}>
            <td>${pub.tipo}</td>
            <td class="counter" data-target="${pub.nac}">0</td>
            <td class="counter" data-target="${pub.inter}">0</td>
            <td class="counter" data-target="${pub.filaTotal}">0</td>
        </tr>
        `;
    });

    // 4. Agregar la fila del TOTAL
    htmlTabla += `
        <tr class="data-table-total">
        <td style="font-family: var(--font-display); text-transform: uppercase; font-size: 12px; letter-spacing: 0.05em;">TOTAL</td>
        <td class="counter" data-target="${totalNacional}">0</td>
        <td class="counter" data-target="${totalInternacional}">0</td>
        <td class="counter" data-target="${granTotal}">0</td>
        </tr>
    `;

    setSafeHTML(document.getElementById('b8-table-body'), htmlTabla);

    // =========================================================================
    // DETONADOR DE ANIMACIONES
    // =========================================================================
    setTimeout(() => {
        const cardsContainer = document.getElementById('bloque-08-cards');
        if(!cardsContainer) return;

        // Detonar contadores (incluye los de la tabla que acaban de inyectarse)
        cardsContainer.querySelectorAll('.counter').forEach(c => {
        const target = parseFloat(c.getAttribute('data-target') || 0);
        animarDato(c, target);
        });
    }, 50);

    })
    .catch(error => {
    console.error('Detalle del error en Bloque 08:', error);
    });
});

// =========================================================================
// AUTOMATIZACIÓN BLOQUE 09: PATENTES INSTITUCIONALES
// =========================================================================
window.addEventListener('DOMContentLoaded', () => {
fetchSheetData('09_Patentes').then(data => {

    let textosInterfase = {};
    let otorgadas = 0;
    let enProceso = 0;

    for (let i = 0; i < data.length; i++) {
        const row = data[i];
        if (!row || row.length === 0) continue;

        // Mapeo Textos Naranjas (Col G, H, I)
        const keyTexto = (row[6] || '').trim();
        if (keyTexto) {
        textosInterfase[keyTexto] = { 
            h: (row[7] || '').trim(),
            i: (row[8] || '').trim() 
        };
        }

        // Mapeo Datos Tabla (Col A y B)
        let estatus = (row[0] || '').trim();
        let cantidad = cleanNum(row[1]);

        if (estatus.includes('Otorgadas')) otorgadas = cantidad;
        else if (estatus.includes('En Proceso')) enProceso = cantidad;
    }

    const b9 = document.getElementById('bloque-09-cards');
    if (!b9) return;

    let totalPatentes = otorgadas + enProceso;

    // 1. Textos Generales
    if (textosInterfase['PRIMERA LÍNEA']) document.getElementById('b9-tag-text').innerText = textosInterfase['PRIMERA LÍNEA'].h;
    if (textosInterfase['LÍNEA PRINCIPAL']) document.getElementById('b9-title').innerText = textosInterfase['LÍNEA PRINCIPAL'].h;
    if (textosInterfase['INTRODUCCIÓN']) document.getElementById('b9-lead').innerText = textosInterfase['INTRODUCCIÓN'].h;
    if (textosInterfase['FECHA DE CORTE']) document.getElementById('b9-date').innerText = `Corte al ${textosInterfase['FECHA DE CORTE'].h.toLowerCase()}`;
    
    if (textosInterfase['LINK SUPERIOR']) {
        const linkSup = document.getElementById('b9-link-sup');
        setSafeHTML(linkSup, `${textosInterfase['LINK SUPERIOR'].h} &#8599;`);
        linkSup.href = safeUrl(textosInterfase['LINK SUPERIOR'].i);
    }

    // 2. Tarjeta Patentes
    if (textosInterfase['TARJETA 1 PRIMERA LÍNEA']) document.getElementById('b9-t1-tag').innerText = textosInterfase['TARJETA 1 PRIMERA LÍNEA'].h;
    if (textosInterfase['TARJETA 1 SECUNDARIA']) document.getElementById('b9-t1-sec').innerText = textosInterfase['TARJETA 1 SECUNDARIA'].h;
    
    if (textosInterfase['TARJETA 1 LINK']) {
        const t1Link = document.getElementById('b9-t1-link');
        setSafeHTML(t1Link, `${textosInterfase['TARJETA 1 LINK'].h} &#8599;`);
        t1Link.href = safeUrl(textosInterfase['TARJETA 1 LINK'].i);
    }

    document.getElementById('b9-total-num').setAttribute('data-target', totalPatentes);
    document.getElementById('b9-otorgadas-num').setAttribute('data-target', otorgadas);
    document.getElementById('b9-proceso-num').setAttribute('data-target', enProceso);

    // =========================================================================
    // DETONADOR DE ANIMACIONES
    // =========================================================================
    setTimeout(() => {
        const cardsContainer = document.getElementById('bloque-09-cards');
        if(!cardsContainer) return;

        cardsContainer.querySelectorAll('.counter').forEach(c => {
        const target = parseFloat(c.getAttribute('data-target') || 0);
        animarDato(c, target);
        });
    }, 50);

    })
    .catch(error => {
    console.error('Detalle del error en Bloque 09:', error);
    });
});

// =========================================================================
// AUTOMATIZACIÓN BLOQUE 10: PRODUCCIÓN EDITORIAL
// =========================================================================
window.addEventListener('DOMContentLoaded', () => {
fetchSheetData('10_Editorial').then(data => {

    let textosInterfase = {};
    let impresas = 0;
    let digitales = 0;
    let revistas = 0;

    for (let i = 0; i < data.length; i++) {
        const row = data[i];
        if (!row || row.length === 0) continue;

        // Mapeo Textos Naranjas (Col G, H)
        const keyTexto = (row[6] || '').trim();
        if (keyTexto) {
        textosInterfase[keyTexto] = { h: (row[7] || '').trim() };
        }

        // Mapeo Datos Tabla (Col A y B)
        let tipoObra = (row[0] || '').trim();
        let cantidad = cleanNum(row[1]);

        if (tipoObra.includes('Impresas')) impresas = cantidad;
        else if (tipoObra.includes('Digitales')) digitales = cantidad;
        else if (tipoObra.includes('Revistas')) revistas = cantidad;
    }

    const b10 = document.getElementById('bloque-10-cards');
    if (!b10) return;

    // 1. Textos Generales
    if (textosInterfase['PRIMERA LÍNEA']) document.getElementById('b10-tag-text').innerText = textosInterfase['PRIMERA LÍNEA'].h;
    if (textosInterfase['LÍNEA PRINCIPAL']) document.getElementById('b10-title').innerText = textosInterfase['LÍNEA PRINCIPAL'].h;
    if (textosInterfase['INTRODUCCIÓN']) document.getElementById('b10-lead').innerText = textosInterfase['INTRODUCCIÓN'].h;
    
    let fechaCompleta = textosInterfase['FECHA DE CORTE'] ? textosInterfase['FECHA DE CORTE'].h : '';
    document.getElementById('b10-date').innerText = `Corte al ${fechaCompleta.toLowerCase()}`;
    
    // Extraemos solo el número (año) para inyectarlo en los textos inferiores
    let anioCorte = fechaCompleta.replace(/[^\d]/g, '') || '2025';

    // 2. Tarjetas Individuales
    document.getElementById('b10-impresas-num').setAttribute('data-target', impresas);
    setSafeHTML(document.getElementById('b10-impresas-desc'), `Obras editoriales impresas publicadas durante el ejercicio <strong>${anioCorte}</strong>.`);

    document.getElementById('b10-digitales-num').setAttribute('data-target', digitales);
    setSafeHTML(document.getElementById('b10-digitales-desc'), `Obras editoriales digitales publicadas durante el ejercicio <strong>${anioCorte}</strong>.`);

    document.getElementById('b10-revistas-num').setAttribute('data-target', revistas);
    setSafeHTML(document.getElementById('b10-revistas-desc'), `Revistas publicadas en diferentes formatos y periodicidad durante el ejercicio <strong>${anioCorte}</strong>.`);

    // =========================================================================
    // DETONADOR DE ANIMACIONES
    // =========================================================================
    setTimeout(() => {
        const cardsContainer = document.getElementById('bloque-10-cards');
        if(!cardsContainer) return;

        cardsContainer.querySelectorAll('.counter').forEach(c => {
        const target = parseFloat(c.getAttribute('data-target') || 0);
        animarDato(c, target);
        });
    }, 50);

    })
    .catch(error => {
    console.error('Detalle del error en Bloque 10:', error);
    });
});

// =========================================================================
// AUTOMATIZACIÓN BLOQUE 11: INFRAESTRUCTURA UNIVERSITARIA
// =========================================================================
window.addEventListener('DOMContentLoaded', () => {
fetchSheetData('11_Infraestructura').then(data => {

    let textosInterfase = {};
    let totalMetros = 0;

    for (let i = 0; i < data.length; i++) {
        const row = data[i];
        if (!row || row.length === 0) continue;

        // Mapeo Textos Naranjas (Col G, H, I)
        const keyTexto = (row[6] || '').trim();
        if (keyTexto) {
        textosInterfase[keyTexto] = { 
            h: (row[7] || '').trim(),
            i: (row[8] || '').trim() 
        };
        }

        // Mapeo Datos Tabla (Col A y B)
        let tipoEspacio = (row[0] || '').trim();
        let m2 = cleanNum(row[1]);

        if (tipoEspacio && tipoEspacio !== 'Tipo de Espacio') {
        totalMetros += m2;
        
        // Asignación inteligente por palabras clave a las 8 tarjetas
        const tipoLower = tipoEspacio.toLowerCase();
        
        if (tipoLower.includes('académicos')) {
            document.getElementById('b11-lbl-academicos').innerText = tipoEspacio;
            document.getElementById('b11-num-academicos').setAttribute('data-target', m2);
        } 
        else if (tipoLower.includes('docencia')) {
            document.getElementById('b11-lbl-docencia').innerText = tipoEspacio;
            document.getElementById('b11-num-docencia').setAttribute('data-target', m2);
        }
        else if (tipoLower.includes('otros')) {
            document.getElementById('b11-lbl-otros').innerText = tipoEspacio;
            document.getElementById('b11-num-otros').setAttribute('data-target', m2);
        }
        else if (tipoLower.includes('cómputo')) {
            document.getElementById('b11-lbl-computo').innerText = tipoEspacio;
            document.getElementById('b11-num-computo').setAttribute('data-target', m2);
        }
        else if (tipoLower.includes('laboratorios de especialidad')) {
            document.getElementById('b11-lbl-labespecialidad').innerText = tipoEspacio;
            document.getElementById('b11-num-labespecialidad').setAttribute('data-target', m2);
        }
        else if (tipoLower.includes('talleres')) {
            document.getElementById('b11-lbl-talleres').innerText = tipoEspacio;
            document.getElementById('b11-num-talleres').setAttribute('data-target', m2);
        }
        else if (tipoLower.includes('administrativos')) {
            document.getElementById('b11-lbl-admin').innerText = tipoEspacio;
            document.getElementById('b11-num-admin').setAttribute('data-target', m2);
        }
        else if (tipoLower.includes('estacionamiento')) {
            document.getElementById('b11-lbl-estacionamientos').innerText = tipoEspacio;
            document.getElementById('b11-num-estacionamientos').setAttribute('data-target', m2);
        }
        }
    }

    const b11 = document.getElementById('bloque-11-cards');
    if (!b11) return;

    // 1. Textos Generales
    if (textosInterfase['PRIMERA LÍNEA']) document.getElementById('b11-tag-text').innerText = textosInterfase['PRIMERA LÍNEA'].h;
    if (textosInterfase['LÍNEA PRINCIPAL']) document.getElementById('b11-title').innerText = textosInterfase['LÍNEA PRINCIPAL'].h;
    
    // Armamos el texto combinando la Columna H, la suma matemática y la Columna I
    if (textosInterfase['INTRODUCCIÓN']) {
        let introH = textosInterfase['INTRODUCCIÓN'].h;
        let introI = textosInterfase['INTRODUCCIÓN'].i ? textosInterfase['INTRODUCCIÓN'].i : '';
        setSafeHTML(document.getElementById('b11-lead'), `${introH} <strong>${totalMetros.toLocaleString('es-MX')} metros cuadrados</strong> ${introI}`);
    }
    
    if (textosInterfase['FECHA DE CORTE']) document.getElementById('b11-date').innerText = `Corte al ${textosInterfase['FECHA DE CORTE'].h.toLowerCase()}`;
    
    if (textosInterfase['LINK SUPERIOR']) {
        const linkSup = document.getElementById('b11-link-sup');
        setSafeHTML(linkSup, `${textosInterfase['LINK SUPERIOR'].h} &#8599;`);
        linkSup.href = safeUrl(textosInterfase['LINK SUPERIOR'].i);
    }

    // =========================================================================
    // DETONADOR DE ANIMACIONES
    // =========================================================================
    setTimeout(() => {
        const cardsContainer = document.getElementById('bloque-11-cards');
        if(!cardsContainer) return;

        cardsContainer.querySelectorAll('.counter').forEach(c => {
        const target = parseFloat(c.getAttribute('data-target') || 0);
        animarDato(c, target);
        });
    }, 50);

    })
    .catch(error => {
    console.error('Detalle del error en Bloque 11:', error);
    });
});

// =========================================================================
// AUTOMATIZACIÓN BLOQUE 12: DIRECTORIO DE ESPACIOS
// =========================================================================
window.addEventListener('DOMContentLoaded', () => {
fetchSheetData('12_Directorio').then(data => {

    let textosInterfase = {};
    
    // Diccionario para almacenar el HTML acumulado por categoría
    let listasHTML = {
        campus: '',
        bibliotecas: '',
        auditorios: '',
        deportivos: '',
        esparcimiento: '',
        culturales: '',
        talleres: '',
        laboratorios: '',
        otros: ''
    };

    for (let i = 0; i < data.length; i++) {
        const row = data[i];
        if (!row || row.length === 0) continue;

        // Mapeo Textos Naranjas (Por si en tu hoja los tienes en Col G y H)
        const keyTexto = (row[6] || '').trim();
        if (keyTexto) {
        textosInterfase[keyTexto] = { h: (row[7] || '').trim() };
        }

        // Mapeo Directorio (Col A, B, C)
        let categoria = (row[0] || '').trim();
        let nombre = (row[1] || '').trim();
        let enlace = (row[2] || '').trim();

        if (categoria && categoria !== 'Categoría' && nombre) {
        let catLower = categoria.toLowerCase();
        
        // Construimos la línea de HTML (el <li> con su icono y link)
        let itemHTML = `<li class="directory-item"><svg class="directory-icon"><use href="#dir-icon"></use></svg><a href="${enlace}" target="_blank" class="directory-link">${nombre}</a></li>`;

        // Lo agrupamos en la lista que le corresponde
        if (catLower.includes('campus')) listasHTML.campus += itemHTML;
        else if (catLower.includes('bibliotecas')) listasHTML.bibliotecas += itemHTML;
        else if (catLower.includes('auditorios')) listasHTML.auditorios += itemHTML;
        else if (catLower.includes('deportivos')) listasHTML.deportivos += itemHTML;
        else if (catLower.includes('esparcimiento')) listasHTML.esparcimiento += itemHTML;
        else if (catLower.includes('culturales')) listasHTML.culturales += itemHTML;
        else if (catLower.includes('talleres')) listasHTML.talleres += itemHTML;
        else if (catLower.includes('laboratorios')) listasHTML.laboratorios += itemHTML;
        else if (catLower.includes('otros')) listasHTML.otros += itemHTML;
        }
    }

    const b12 = document.getElementById('bloque-12-cards');
    if (!b12) return;

    // 1. Textos Generales (si existen en el Sheets, si no, respeta el HTML)
    if (textosInterfase['PRIMERA LÍNEA']) document.getElementById('b12-tag-text').innerText = textosInterfase['PRIMERA LÍNEA'].h;
    if (textosInterfase['LÍNEA PRINCIPAL']) document.getElementById('b12-title').innerText = textosInterfase['LÍNEA PRINCIPAL'].h;
    if (textosInterfase['INTRODUCCIÓN']) setSafeHTML(document.getElementById('b12-lead'), textosInterfase['INTRODUCCIÓN'].h);

    // 2. Inyección de las listas armadas
    if (document.getElementById('b12-list-campus')) setSafeHTML(document.getElementById('b12-list-campus'), listasHTML.campus);
    if (document.getElementById('b12-list-bibliotecas')) setSafeHTML(document.getElementById('b12-list-bibliotecas'), listasHTML.bibliotecas);
    if (document.getElementById('b12-list-auditorios')) setSafeHTML(document.getElementById('b12-list-auditorios'), listasHTML.auditorios);
    if (document.getElementById('b12-list-deportivos')) setSafeHTML(document.getElementById('b12-list-deportivos'), listasHTML.deportivos);
    if (document.getElementById('b12-list-esparcimiento')) setSafeHTML(document.getElementById('b12-list-esparcimiento'), listasHTML.esparcimiento);
    if (document.getElementById('b12-list-culturales')) setSafeHTML(document.getElementById('b12-list-culturales'), listasHTML.culturales);
    if (document.getElementById('b12-list-talleres')) setSafeHTML(document.getElementById('b12-list-talleres'), listasHTML.talleres);
    if (document.getElementById('b12-list-laboratorios')) setSafeHTML(document.getElementById('b12-list-laboratorios'), listasHTML.laboratorios);
    if (document.getElementById('b12-list-otros')) setSafeHTML(document.getElementById('b12-list-otros'), listasHTML.otros);

    })
    .catch(error => {
    console.error('Detalle del error en Bloque 12:', error);
    });
}); 

// =========================================================================
// AUTOMATIZACIÓN BLOQUE 13: PERSONAL ADMINISTRATIVO
// =========================================================================
window.addEventListener('DOMContentLoaded', () => {
fetchSheetData('13_Personal_Administrativo').then(data => {

    let textosInterfase = {};
    
    let sindH = 0, sindM = 0;
    let confH = 0, confM = 0;

    for (let i = 0; i < data.length; i++) {
        const row = data[i];
        if (!row || row.length === 0) continue;

        // Mapeo Textos (Col G, H, I)
        const keyTexto = (row[6] || '').trim();
        if (keyTexto) {
        textosInterfase[keyTexto] = { h: (row[7] || '').trim(), i: (row[8] || '').trim() };
        }

        // Mapeo Datos Tabla (Col A, B, C)
        let regimen = (row[0] || '').trim();
        if (regimen.includes('Sindicalizados')) {
        sindH = cleanNum(row[1]);
        sindM = cleanNum(row[2]);
        } else if (regimen.includes('De Confianza')) {
        confH = cleanNum(row[1]);
        confM = cleanNum(row[2]);
        }
    }

    const b13 = document.getElementById('bloque-13-cards');
    if (!b13) return;

    // Cálculos Matemáticos
    let sindTotal = sindH + sindM;
    let confTotal = confH + confM;
    let granTotal = sindTotal + confTotal;
    let totalHombres = sindH + confH;
    let totalMujeres = sindM + confM;

    // 1. Textos Generales
    if (textosInterfase['PRIMERA LÍNEA']) document.getElementById('b13-tag-text').innerText = textosInterfase['PRIMERA LÍNEA'].h;
    if (textosInterfase['LÍNEA PRINCIPAL']) document.getElementById('b13-title').innerText = textosInterfase['LÍNEA PRINCIPAL'].h;
    if (textosInterfase['INTRODUCCIÓN']) document.getElementById('b13-lead').innerText = textosInterfase['INTRODUCCIÓN'].h;
    if (textosInterfase['FECHA DE CORTE']) document.getElementById('b13-date').innerText = `Corte al ${textosInterfase['FECHA DE CORTE'].h.toLowerCase()}`;
    if (textosInterfase['LINK SUPERIOR']) {
        const linkSup = document.getElementById('b13-link-sup');
        setSafeHTML(linkSup, `${textosInterfase['LINK SUPERIOR'].h} &#8599;`);
        linkSup.href = safeUrl(textosInterfase['LINK SUPERIOR'].i);
    }

    // 2. Tarjeta 1: Total
    if (textosInterfase['TARJETA 1 PRIMERA LÍNEA']) document.getElementById('b13-t1-tag').innerText = textosInterfase['TARJETA 1 PRIMERA LÍNEA'].h;
    if (textosInterfase['TARJETA 1 SECUNDARIA']) document.getElementById('b13-t1-desc').innerText = textosInterfase['TARJETA 1 SECUNDARIA'].h;

    const pctMujeres = granTotal > 0 ? ((totalMujeres / granTotal) * 100).toFixed(1) : 0;
    const pctHombres = granTotal > 0 ? ((totalHombres / granTotal) * 100).toFixed(1) : 0;
    
    setSafeHTML(document.getElementById('b13-total-mujeres-txt'), `<strong>${totalMujeres.toLocaleString('es-MX')}</strong> Mujeres (${pctMujeres}%)`);
    setSafeHTML(document.getElementById('b13-total-hombres-txt'), `<strong>${totalHombres.toLocaleString('es-MX')}</strong> Hombres (${pctHombres}%)`);
    document.getElementById('b13-total-plantilla').setAttribute('data-target', granTotal);

    // 3. Tarjeta 2: Sindicalizados
    if (textosInterfase['TARJETA 2 PRIMERA LÍNEA']) document.getElementById('b13-t2-tag').innerText = textosInterfase['TARJETA 2 PRIMERA LÍNEA'].h;
    if (textosInterfase['TARJETA 2 SECUNDARIA']) document.getElementById('b13-t2-sec').innerText = textosInterfase['TARJETA 2 SECUNDARIA'].h;
    if (textosInterfase['TARJETA 2 CONCLUSIÓN']) document.getElementById('b13-t2-concl').innerText = textosInterfase['TARJETA 2 CONCLUSIÓN'].h;

    const sindPctTotal = granTotal > 0 ? ((sindTotal / granTotal) * 100).toFixed(1) : 0;
    document.getElementById('b13-sind-total').setAttribute('data-target', sindTotal);
    document.getElementById('b13-sind-pct').innerText = `${sindPctTotal}% del total`;

    const pctSindH = sindTotal > 0 ? ((sindH / sindTotal) * 100).toFixed(1) : 0;
    const pctSindM = sindTotal > 0 ? ((sindM / sindTotal) * 100).toFixed(1) : 0;
    document.getElementById('b13-sind-h-num').setAttribute('data-target', sindH);
    document.getElementById('b13-sind-h-pct').innerText = `${pctSindH}%`;
    document.getElementById('b13-sind-m-num').setAttribute('data-target', sindM);
    document.getElementById('b13-sind-m-pct').innerText = `${pctSindM}%`;

    // 4. Tarjeta 3: De Confianza
    if (textosInterfase['TARJETA 3 PRIMERA LÍNEA']) document.getElementById('b13-t3-tag').innerText = textosInterfase['TARJETA 3 PRIMERA LÍNEA'].h;
    if (textosInterfase['TARJETA 3 SECUNDARIA']) document.getElementById('b13-t3-sec').innerText = textosInterfase['TARJETA 3 SECUNDARIA'].h;
    if (textosInterfase['TARJETA 3 CONCLUSIÓN']) document.getElementById('b13-t3-concl').innerText = textosInterfase['TARJETA 3 CONCLUSIÓN'].h;

    const confPctTotal = granTotal > 0 ? ((confTotal / granTotal) * 100).toFixed(1) : 0;
    document.getElementById('b13-conf-total').setAttribute('data-target', confTotal);
    document.getElementById('b13-conf-pct').innerText = `${confPctTotal}% del total`;

    const pctConfH = confTotal > 0 ? ((confH / confTotal) * 100).toFixed(1) : 0;
    const pctConfM = confTotal > 0 ? ((confM / confTotal) * 100).toFixed(1) : 0;
    document.getElementById('b13-conf-h-num').setAttribute('data-target', confH);
    document.getElementById('b13-conf-h-pct').innerText = `${pctConfH}%`;
    document.getElementById('b13-conf-m-num').setAttribute('data-target', confM);
    document.getElementById('b13-conf-m-pct').innerText = `${pctConfM}%`;

    // =========================================================================
    // DETONADOR DE ANIMACIONES (INCLUYENDO LÍQUIDOS)
    // =========================================================================
    setTimeout(() => {
        const cardsContainer = document.getElementById('bloque-13-cards');
        if(!cardsContainer) return;

        // Animar todos los contadores
        cardsContainer.querySelectorAll('.counter').forEach(c => {
        const target = parseFloat(c.getAttribute('data-target') || 0);
        animarDato(c, target);
        });

        // Animar las 4 siluetas líquidas manipulando atributos SVG
        const fillSindH = (pctSindH / 100) * 200;
        document.getElementById('b13-sind-liquid-h').setAttribute('height', fillSindH);
        document.getElementById('b13-sind-liquid-h').setAttribute('y', 200 - fillSindH);

        const fillSindM = (pctSindM / 100) * 200;
        document.getElementById('b13-sind-liquid-m').setAttribute('height', fillSindM);
        document.getElementById('b13-sind-liquid-m').setAttribute('y', 200 - fillSindM);

        const fillConfH = (pctConfH / 100) * 200;
        document.getElementById('b13-conf-liquid-h').setAttribute('height', fillConfH);
        document.getElementById('b13-conf-liquid-h').setAttribute('y', 200 - fillConfH);

        const fillConfM = (pctConfM / 100) * 200;
        document.getElementById('b13-conf-liquid-m').setAttribute('height', fillConfM);
        document.getElementById('b13-conf-liquid-m').setAttribute('y', 200 - fillConfM);

    }, 50);

    })
    .catch(error => {
    console.error('Detalle del error en Bloque 13:', error);
    });
});

// =========================================================================
// AUTOMATIZACIÓN BLOQUE 14: INFORMES Y REPORTES INSTITUCIONALES
// =========================================================================
window.addEventListener('DOMContentLoaded', () => {
fetchSheetData('14_Reportes').then(data => {

    let textosInterfase = {};
    let reportes = [];

    for (let i = 0; i < data.length; i++) {
        const row = data[i];
        if (!row || row.length === 0) continue;

        // Mapeo Textos Generales (Ajustado a Columnas I y J -> Índices 8 y 9)
        const keyTexto = (row[8] || '').trim();
        if (keyTexto) {
        textosInterfase[keyTexto] = { j: (row[9] || '').trim() };
        }

        // Mapeo Datos de las Tarjetas (Columnas A - F -> Índices 0 - 5)
        let cat = (row[0] || '').trim();
        let titulo = (row[1] || '').trim();
        let badge = (row[2] || '').trim();
        let desc = (row[3] || '').trim();
        let btn = (row[4] || '').trim();
        let url = (row[5] || '').trim();

        if (cat && cat !== 'Categoría (Tag)') {
        reportes.push({ cat, titulo, badge, desc, btn, url });
        }
    }

    const b14 = document.getElementById('bloque-14-cards');
    if (!b14) return;

    // 1. Inyectar Textos Generales
    if (textosInterfase['PRIMERA LÍNEA']) document.getElementById('b14-tag-text').innerText = textosInterfase['PRIMERA LÍNEA'].j;
    if (textosInterfase['LÍNEA PRINCIPAL']) document.getElementById('b14-title').innerText = textosInterfase['LÍNEA PRINCIPAL'].j;
    if (textosInterfase['INTRODUCCIÓN']) document.getElementById('b14-lead').innerText = textosInterfase['INTRODUCCIÓN'].j;
    if (textosInterfase['FECHA DE CORTE']) document.getElementById('b14-date').innerText = `Corte institucional ${textosInterfase['FECHA DE CORTE'].j}`;

    // 2. Inyectar Datos Tarjeta 1
    if (reportes.length > 0) {
        document.getElementById('b14-c1-tag').innerText = reportes[0].cat;
        document.getElementById('b14-c1-title').innerText = reportes[0].titulo;
        // document.getElementById('b14-c1-badge').innerText = reportes[0].badge;
        document.getElementById('b14-c1-desc').innerText = reportes[0].desc;
        
        const link1 = document.getElementById('b14-c1-link');
        setSafeHTML(link1, `${reportes[0].btn} &#8599;`);
        link1.href = safeUrl(reportes[0].url);
    }

    // 3. Inyectar Datos Tarjeta 2
    if (reportes.length > 1) {
        document.getElementById('b14-c2-tag').innerText = reportes[1].cat;
        document.getElementById('b14-c2-title').innerText = reportes[1].titulo;
        // document.getElementById('b14-c2-badge').innerText = reportes[1].badge;
        document.getElementById('b14-c2-desc').innerText = reportes[1].desc;
        
        const link2 = document.getElementById('b14-c2-link');
        setSafeHTML(link2, `${reportes[1].btn} &#8599;`);
        link2.href = safeUrl(reportes[1].url);
    }

    })
    .catch(error => {
    console.error('Detalle del error en Bloque 14:', error);
    });
});

// =========================================================================
// AUTOMATIZACIÓN BLOQUE 15: ESCUELAS INCORPORADAS (pestaña 16_Incorporadas)
// =========================================================================
window.addEventListener('DOMContentLoaded', () => {
Promise.all([
    fetchSheetData('16_Incorporadas'),
    USE_LOCAL_XLSX
        ? Promise.resolve([])
        : fetch(`${getCsvUrl('16_Incorporadas')}&range=${encodeURIComponent('E1:AV2')}&headers=0`)
            .then(res => (res.ok ? res.text() : ''))
            .then(csv => (csv ? parseCSV(csv) : []))
            .catch(() => [])
]).then(([data, headerRows]) => {

    // Normaliza etiquetas: mayúsculas, sin acentos y con un solo espacio entre palabras
    const normalizar = (txt) => String(txt || '')
        .trim()
        .toUpperCase()
        .normalize('NFD')
        .replace(/[\u0300-\u036f]/g, '')
        .replace(/\s+/g, ' ');

    const ETIQUETAS_TEXTO = ['PRIMERA LINEA', 'LINEA PRINCIPAL', 'INTRODUCCION', 'FECHA DE CORTE'];

    let textos = {};   // Textos naranjas: { b: Columna B, c: Columna C }
    let total = 0, conPlan = 0, incBachillerato = 0, incTecnico = 0, profesores = 0, egresados = 0, anioInicio = 0;

    for (let i = 0; i < data.length; i++) {
        const row = data[i];
        if (!row || row.length === 0) continue;

        const clave = normalizar(row[0]);
        const valor = String(row[1] || '').trim();
        if (!clave) continue;

        // Mapeo Textos (Col A = etiqueta, Col B = texto, Col C = complemento)
        if (clave.startsWith('TARJETA') || ETIQUETAS_TEXTO.includes(clave)) {
            textos[clave] = { b: valor, c: String(row[2] || '').trim() };
            continue;
        }

        // Mapeo Datos numéricos (Col A = indicador, Col B = valor)
        if (clave.includes('TOTAL') && clave.includes('ESCUELAS')) total = cleanNum(valor);
        else if (clave === 'BACHILLERATO') incBachillerato = cleanNum(valor);
        else if (clave === 'TECNICO' || clave === 'NIVEL TECNICO') incTecnico = cleanNum(valor);
        else if (clave.includes('PLAN DE ESTUDIOS')) conPlan = cleanNum(valor);
        else if (clave.includes('PROFESORES')) profesores = cleanNum(valor);
        else if (clave.includes('EGRESADOS')) egresados = cleanNum(valor);
        else if (clave.includes('INICIO')) anioInicio = cleanNum(valor);
    }

    const b15 = document.getElementById('bloque-15-cards');
    if (!b15) return;

    const txt = (clave) => (textos[clave] && textos[clave].b) || '';
    const ponerTexto = (id, valor) => {
        const el = document.getElementById(id);
        if (el && valor) el.innerText = valor;
    };

    // 1. Textos Generales
    ponerTexto('b15-tag-text', txt('PRIMERA LINEA'));
    ponerTexto('b15-title', txt('LINEA PRINCIPAL'));
    ponerTexto('b15-lead', txt('INTRODUCCION'));

    const fecha = document.getElementById('b15-date');
    if (txt('FECHA DE CORTE')) fecha.innerText = `Corte institucional ${txt('FECHA DE CORTE')}`;
    else fecha.style.display = 'none';

    // 2. Tarjeta 1: total de escuelas, año de inicio y años de trayectoria
    ponerTexto('b15-t1-tag', txt('TARJETA 1 PRIMERA LINEA'));
    ponerTexto('b15-t1-desc', txt('TARJETA 1 SECUNDARIA'));
    document.getElementById('b15-total').setAttribute('data-target', total);

    // Línea de tiempo: del año de inicio (primer bachillerato incorporado) al año de la fecha de corte
    const timeline = document.getElementById('b15-timeline');
    const anioCorteTxt = (txt('FECHA DE CORTE').match(/\b(?:19|20)\d{2}\b/) || [])[0];
    const anioFinal = anioCorteTxt ? parseInt(anioCorteTxt, 10) : new Date().getFullYear();
    if (anioInicio) {
        document.getElementById('b15-anio').innerText = String(anioInicio);
        document.getElementById('b15-anio-actual').innerText = String(anioFinal);
        document.getElementById('b15-anios').innerText = Math.max(anioFinal - anioInicio, 0);
        document.getElementById('b15-total-tl').innerText = total.toLocaleString('es-MX');
    } else if (timeline) {
        timeline.style.display = 'none';
    }

    // 3. Tarjeta 2: desglose de instituciones incorporadas por nivel (Bachillerato / Técnico)
    ponerTexto('b15-t2-tag', txt('TARJETA 2 PRIMERA LINEA'));
    const bachCount = (incBachillerato + incTecnico > 0) ? incBachillerato : conPlan;
    const tecCount = (incBachillerato + incTecnico > 0) ? incTecnico : 0;
    const totalNiveles = total > 0 ? total : (bachCount + tecCount);

    const bachNumEl = document.getElementById('b15-bach-num');
    const tecNumEl = document.getElementById('b15-tec-num');
    if (bachNumEl) bachNumEl.setAttribute('data-target', bachCount);
    if (tecNumEl) tecNumEl.setAttribute('data-target', tecCount);

    const fmtPct = (v) => totalNiveles > 0
        ? `${((v / totalNiveles) * 100).toLocaleString('es-MX', { minimumFractionDigits: 1, maximumFractionDigits: 1 })}%`
        : '0.0%';
    ponerTexto('b15-bach-pct', fmtPct(bachCount));
    ponerTexto('b15-tec-pct', fmtPct(tecCount));

    const t2DescEl = document.getElementById('b15-t2-desc');
    if (t2DescEl) {
        setSafeHTML(
            t2DescEl,
            `De las <strong>${totalNiveles.toLocaleString('es-MX')}</strong> instituciones incorporadas vigentes, <strong>${bachCount.toLocaleString('es-MX')}</strong> corresponden a Bachillerato y <strong>${tecCount.toLocaleString('es-MX')}</strong> a Técnico.`
        );
    }

    const escuelas = document.getElementById('b15-schools');
    if (escuelas && totalNiveles > 0 && totalNiveles <= 120) {
        const icono = '<svg viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><path d="M12 3 2 8v2h20V8L12 3z"></path><path d="M4 11v7H3v3h18v-3h-1v-7h-3v7h-2v-7h-2v7h-2v-7H9v7H7v-7H4z"></path></svg>';
        let html = '';
        for (let i = 0; i < totalNiveles; i++) {
            let claseNivel = '';
            let tituloNivel = 'Institución incorporada';
            if (i < bachCount) {
                claseNivel = ' b15-school--bachillerato';
                tituloNivel = 'Bachillerato';
            } else if (i < bachCount + tecCount) {
                claseNivel = ' b15-school--tecnico';
                tituloNivel = 'Técnico';
            }
            html += `<span class="b15-school${claseNivel}" title="${tituloNivel}" style="transition-delay: ${i * 30}ms;">${icono}</span>`;
        }
        setSafeHTML(escuelas, html);
        escuelas.setAttribute('aria-label', `${bachCount} instituciones de Bachillerato y ${tecCount} de nivel Técnico de un total de ${totalNiveles} incorporadas`);
    } else if (escuelas) {
        escuelas.style.display = 'none';
    }

    // 4. Tarjeta 3: profesores (Col B + promedio calculado + Col C)
    ponerTexto('b15-t3-tag', txt('TARJETA 3 PRIMERA LINEA'));
    document.getElementById('b15-prof-num').setAttribute('data-target', profesores);
    const t3 = textos['TARJETA 3 SECUNDARIA'];
    if (t3 && t3.b) {
        const promedio = total > 0 ? Math.round(profesores / total).toLocaleString('es-MX') : '';
        const partes = promedio
            ? [t3.b, `<strong>${promedio}</strong>`, escapeHTML(t3.c)]
            : [t3.b.replace(/,?\s*con un promedio de\s*$/i, '')];
        let html = escapeHTML(partes[0]);
        if (partes.length > 1) html += ` ${partes[1]}${partes[2] ? ' ' + partes[2] : ''}`;
        if (!/[.!?]$/.test(html)) html += '.';
        setSafeHTML(document.getElementById('b15-t3-desc'), html);
    }

    // 5. Desglose histórico de egresados por nivel y por escuela (Cols E:H, J:L, N:AV)
    const filaHeadersEtoAV = (headerRows && headerRows[0]) ? headerRows[0] : [];
    const filaPeriodosEtoAV = (headerRows && headerRows[1]) ? headerRows[1] : [];
    const getHeaderCol = (colIdx) => {
        const desdeRango = colIdx >= 4 ? String(filaHeadersEtoAV[colIdx - 4] || '').trim() : '';
        const desdeData = data[0] ? String(data[0][colIdx] || '').trim() : '';
        return desdeRango || desdeData;
    };
    const getPeriodoCol = (colIdx) => {
        const desdeRango = colIdx >= 4 ? String(filaPeriodosEtoAV[colIdx - 4] || '').trim() : '';
        const desdeData = (data[1] && !/^\d{4}$/.test(String(data[1][colIdx] || '').trim()))
            ? String(data[1][colIdx] || '').trim()
            : '';
        return desdeRango || desdeData;
    };
    const formatearPeriodoInc = (raw) => {
        const txtRaw = String(raw || '').trim();
        if (!txtRaw) return { texto: 'Sin registro', vigente: false, tieneDato: false, startYear: null, endYear: null };
        const vigente = /actual/i.test(txtRaw);
        const texto = txtRaw
            .replace(/\s*-\s*/g, ' – ')
            .replace(/actual/i, 'Actual');
        const anios4 = (txtRaw.match(/\b(?:19|20)\d{2}\b/g) || []).map(Number);
        const startYear = anios4[0] || null;
        const endYear = !vigente && anios4[1] ? anios4[1] : null;
        return { texto, vigente, tieneDato: true, startYear, endYear };
    };

    const NIVELES_CFG = [
        { id: 'bachillerato', label: 'Bachillerato', hex: '#163072', badgeBg: 'rgba(22, 48, 114, 0.1)', yearCol: 14, schoolStart: 15, schoolEnd: 47 },
        { id: 'secundaria', label: 'Secundaria', hex: '#156082', badgeBg: 'rgba(21, 96, 130, 0.12)', yearCol: 10, schoolStart: 11, schoolEnd: 11 },
        { id: 'tecnico', label: 'Técnico', hex: '#BE0068', badgeBg: 'rgba(190, 0, 104, 0.1)', yearCol: 5, schoolStart: 6, schoolEnd: 7 }
    ];

    const aniosSet = new Set();
    const escuelasEgresados = [];
    const seriesNiveles = NIVELES_CFG.map(cfg => {
        const porAnio = new Map();
        const colsEscuelas = [];
        for (let c = cfg.schoolStart; c <= cfg.schoolEnd; c++) {
            const nombre = getHeaderCol(c);
            if (nombre && !/^(generaci[oó]n|a[nñ]o egreso)$/i.test(nombre)) {
                const incInfo = formatearPeriodoInc(getPeriodoCol(c));
                colsEscuelas.push({
                    colIdx: c,
                    nombre,
                    periodoInc: incInfo.texto,
                    vigente: incInfo.vigente,
                    tienePeriodoInc: incInfo.tieneDato,
                    startYear: incInfo.startYear,
                    endYear: incInfo.endYear,
                    nivelId: cfg.id,
                    nivelLabel: cfg.label,
                    hex: cfg.hex,
                    badgeBg: cfg.badgeBg,
                    porAnio: new Map(),
                    total: 0,
                    minYear: null,
                    maxYear: null
                });
            }
        }

        let totalNivel = 0;
        let minYearNivel = null;
        let maxYearNivel = null;
        for (let r = 1; r < data.length; r++) {
            const row = data[r];
            if (!row) continue;
            const anio = parseInt(String(row[cfg.yearCol] || '').replace(/\D/g, ''), 10);
            if (!anio || anio < 1900 || anio > 2100) continue;

            aniosSet.add(anio);
            minYearNivel = minYearNivel === null ? anio : Math.min(minYearNivel, anio);
            maxYearNivel = maxYearNivel === null ? anio : Math.max(maxYearNivel, anio);
            let sumaFila = 0;
            colsEscuelas.forEach(esc => {
                const val = cleanNum(row[esc.colIdx]);
                if (val > 0) {
                    esc.porAnio.set(anio, (esc.porAnio.get(anio) || 0) + val);
                    esc.total += val;
                    esc.minYear = esc.minYear === null ? anio : Math.min(esc.minYear, anio);
                    esc.maxYear = esc.maxYear === null ? anio : Math.max(esc.maxYear, anio);
                    sumaFila += val;
                }
            });
            porAnio.set(anio, (porAnio.get(anio) || 0) + sumaFila);
            totalNivel += sumaFila;
        }

        escuelasEgresados.push(...colsEscuelas);
        return { ...cfg, porAnio, total: totalNivel, minYear: minYearNivel, maxYear: maxYearNivel };
    });

    const aniosEgreso = Array.from(aniosSet).sort((a, b) => a - b);
    const seriesMetaB15 = seriesNiveles.map(s => ({
        ...s,
        valores: aniosEgreso.map(anio => s.porAnio.get(anio) || 0)
    }));
    const totalCalculadoEgresados = seriesMetaB15.reduce((acc, s) => acc + s.total, 0);
    const totalEgresadosFinal = egresados > 0 ? egresados : totalCalculadoEgresados;

    // 5a. Tarjeta 4: egresados + resumen por nivel
    ponerTexto('b15-t4-tag', txt('TARJETA 4 PRIMERA LINEA'));
    ponerTexto('b15-t4-desc', txt('TARJETA 4 SECUNDARIA'));
    document.getElementById('b15-egr-num').setAttribute('data-target', totalEgresadosFinal);

    const nivelesBox = document.getElementById('b15-egr-niveles');
    if (nivelesBox && totalCalculadoEgresados > 0) {
        const R = 70;
        const CIRCUMFERENCE = 2 * Math.PI * R;
        let currentOffset = 0;
        let htmlDonutSegments = '';
        let htmlDonutLabels = '';

        const posiciones = [
            'bottom: 8%; right: -22%;',
            'top: 24%; left: -22%;',
            'top: -10%; left: 26%;'
        ];

        const nivelesOrdenados = [...seriesMetaB15].sort((a, b) => b.total - a.total);
        const minArc = 8;
        const rawArcs = nivelesOrdenados.map(s => (s.total / totalCalculadoEgresados) * CIRCUMFERENCE);
        const adjustedArcs = rawArcs.map(a => (a > 0 && a < minArc ? minArc : a));
        const sumAdjusted = adjustedArcs.reduce((acc, a) => acc + a, 0);
        const scale = sumAdjusted > 0 ? CIRCUMFERENCE / sumAdjusted : 1;

        nivelesOrdenados.forEach((s, idx) => {
            const pct = ((s.total / totalCalculadoEgresados) * 100).toFixed(1);
            const dashLength = adjustedArcs[idx] * scale;
            const coord = posiciones[idx] || posiciones[0];

            htmlDonutLabels += `
                <div class="floating-label" style="${coord} transition-delay: 0.${idx + 1}s;">
                    <span class="dot" style="background: ${s.hex};"></span>
                    <span>${escapeHTML(s.label)} <strong>${pct}%</strong></span>
                </div>`;

            htmlDonutSegments += `
                <circle class="donut-segment" cx="90" cy="90" r="${R}" stroke="${s.hex}" data-dash="${dashLength.toFixed(2)} ${CIRCUMFERENCE.toFixed(2)}" stroke-dashoffset="${(-currentOffset).toFixed(2)}" style="stroke-dasharray: 0 440;"></circle>`;

            currentOffset += dashLength;
        });

        const legendHtml = nivelesOrdenados.map(s => `
            <div class="b15-egr-nivel-row">
                <div class="b15-egr-nivel-left">
                    <span class="b15-egr-nivel-dot" style="background: ${s.hex};"></span>
                    <span>${escapeHTML(s.label)}</span>
                </div>
                <div class="b15-egr-nivel-val">
                    ${s.total.toLocaleString('es-MX')} <span style="font-size: 11px; font-weight: 600; color: var(--text-muted);">egresados</span>
                </div>
            </div>`).join('');

        setSafeHTML(nivelesBox, `
            <div class="b15-egr-donut-wrap">
                <div class="donut-wrapper">
                    ${htmlDonutLabels}
                    <svg class="donut-svg" viewBox="0 0 180 180" role="img" aria-label="Composición de egresados por nivel educativo">
                        <circle class="donut-circle-bg" cx="90" cy="90" r="70" />
                        ${htmlDonutSegments}
                    </svg>
                    <div class="donut-center-info">
                        <div class="donut-center-total">100%</div>
                        <div class="donut-center-label">Total</div>
                    </div>
                </div>
            </div>
            <div class="b15-egr-legend">${legendHtml}</div>
        `);
    }

    // 5b. Tarjeta de Línea de Tiempo de Egresados por Año de Egreso (3 niveles)
    const tsCard = document.getElementById('b15-timeseries-card');
    const tsChartWrap = document.getElementById('b15-ts-chart-wrap');
    const tsLegend = document.getElementById('b15-ts-legend');
    const tsDetail = document.getElementById('b15-ts-detail');
    const tsTitle = document.getElementById('b15-ts-title');
    const tsFilterBtns = document.querySelectorAll('#b15-ts-filter .segment-btn');

    if (tsCard && tsChartWrap && aniosEgreso.length > 0 && totalCalculadoEgresados > 0) {
        tsCard.style.display = '';
        const anioIni = aniosEgreso[0];
        const anioFin = aniosEgreso[aniosEgreso.length - 1];
        if (tsTitle) {
            tsTitle.textContent = `Histórico de Egresados por Nivel Educativo (${anioIni} – ${anioFin})`;
        }

        let filtroActivo = 'todos';
        let indiceAnioSeleccionado = aniosEgreso.length - 1;

        const construirCurvaSuave = (pts) => {
            if (pts.length === 0) return '';
            if (pts.length === 1) return `M ${pts[0].x.toFixed(1)} ${pts[0].y.toFixed(1)}`;
            let d = `M ${pts[0].x.toFixed(1)} ${pts[0].y.toFixed(1)}`;
            for (let i = 0; i < pts.length - 1; i++) {
                const p0 = pts[i === 0 ? 0 : i - 1];
                const p1 = pts[i];
                const p2 = pts[i + 1];
                const p3 = pts[i + 2 < pts.length ? i + 2 : i + 1];
                const cp1x = p1.x + (p2.x - p0.x) / 6;
                const cp1y = p1.y + (p2.y - p0.y) / 6;
                const cp2x = p2.x - (p3.x - p1.x) / 6;
                const cp2y = p2.y - (p3.y - p1.y) / 6;
                d += ` C ${cp1x.toFixed(1)} ${cp1y.toFixed(1)}, ${cp2x.toFixed(1)} ${cp2y.toFixed(1)}, ${p2.x.toFixed(1)} ${p2.y.toFixed(1)}`;
            }
            return d;
        };

        const actualizarDetalleAnio = (idx, activas) => {
            if (!tsDetail) return;
            const anio = aniosEgreso[idx];
            const totalAnio = activas.reduce((acc, s) => acc + (s.valores[idx] || 0), 0);
            const badges = activas.map(s => {
                const val = s.valores[idx] || 0;
                const pct = totalAnio > 0 ? ((val / totalAnio) * 100).toFixed(1) : '0.0';
                return `
                    <div style="display: flex; align-items: center; gap: 10px; background: #fff; padding: 8px 14px; border-radius: 12px; border: 1px solid rgba(22,48,114,0.08); box-shadow: 0 2px 6px rgba(22,48,114,0.04);">
                        <span style="width: 10px; height: 10px; border-radius: 50%; background: ${s.hex}; flex-shrink: 0;"></span>
                        <div>
                            <div style="font-size: 11px; color: var(--text-secondary); font-weight: 600;">${escapeHTML(s.label)}</div>
                            <div style="font-size: 15px; font-weight: 800; color: var(--uaa-navy);">
                                ${val.toLocaleString('es-MX')}
                                ${activas.length > 1 ? `<span style="font-size: 11px; font-weight: 600; color: var(--text-muted); margin-left: 4px;">(${pct}%)</span>` : ''}
                            </div>
                        </div>
                    </div>`;
            }).join('');

            const htmlDetalle = `
                <div style="display: flex; align-items: center; gap: 14px;">
                    <div style="background: var(--uaa-navy); color: #fff; padding: 8px 16px; border-radius: 12px; text-align: center;">
                        <div style="font-size: 10px; text-transform: uppercase; letter-spacing: 0.08em; opacity: 0.85;">Año de egreso</div>
                        <div style="font-size: 20px; font-weight: 800; line-height: 1.1;">${anio}</div>
                    </div>
                    <div>
                        <div style="font-size: 11px; font-weight: 700; text-transform: uppercase; color: var(--text-secondary); letter-spacing: 0.05em;">
                            ${activas.length > 1 ? 'Total de egresados en el año' : `Egresados de ${escapeHTML(activas[0].label)}`}
                        </div>
                        <div style="font-size: 24px; font-weight: 800; color: var(--uaa-navy); line-height: 1.1;">
                            ${totalAnio.toLocaleString('es-MX')} <span style="font-size: 12px; font-weight: 600; color: var(--text-muted);">egresados</span>
                        </div>
                    </div>
                </div>
                <div style="display: flex; flex-wrap: wrap; gap: 10px;">
                    ${badges}
                </div>
            `;
            setSafeHTML(tsDetail, htmlDetalle);
        };

        const renderSerieTiempo = () => {
            const activas = filtroActivo === 'todos'
                ? seriesMetaB15
                : seriesMetaB15.filter(s => s.id === filtroActivo);

            if (!activas.length) return;

            if (tsLegend) {
                const itemsLeyenda = activas.map(s => {
                    const rangoNivel = (s.minYear && s.maxYear) ? `${s.minYear}–${s.maxYear}` : `${anioIni}–${anioFin}`;
                    return `
                        <div style="display: inline-flex; align-items: center; gap: 8px; padding: 6px 12px; border-radius: 99px; background: rgba(255,255,255,0.75); border: 1px solid rgba(22,48,114,0.08); font-size: 12.5px;">
                            <span style="width: 10px; height: 10px; border-radius: 50%; background: ${s.hex};"></span>
                            <span style="font-weight: 600; color: var(--text-primary);">${escapeHTML(s.label)}:</span>
                            <strong style="color: var(--uaa-navy);">${s.total.toLocaleString('es-MX')}</strong>
                            <span style="font-size: 11px; color: var(--text-muted);">(${rangoNivel})</span>
                        </div>`;
                }).join('');

                setSafeHTML(tsLegend, `
                    <div style="display: flex; flex-wrap: wrap; gap: 8px;">${itemsLeyenda}</div>
                    <div style="font-size: 12px; color: var(--text-muted);">Pasa el cursor o haz clic sobre cualquier año para inspeccionar el desglose</div>
                `);
            }

            const W = 960;
            const H = 265;
            const padL = 56;
            const padR = 26;
            const padT = 16;
            const padB = 36;
            const plotW = W - padL - padR;
            const plotH = H - padT - padB;

            const todosValores = activas.flatMap(s => s.valores);
            const rawMax = Math.max(...todosValores, 10);
            const targetMax = rawMax * 1.1; // ~10% de aire superior sobre el pico máximo
            const rawStep = targetMax / 4;
            const mag = Math.pow(10, Math.floor(Math.log10(rawStep)));
            const norm = rawStep / mag;
            const niceNorm = [1, 1.25, 1.5, 2, 2.5, 3, 3.5, 4, 5, 6, 7.5, 8, 10].find(n => n >= norm) || 10;
            const pasoGrid = Math.max(1, Math.round(niceNorm * mag));
            const maxY = pasoGrid * 4;

            const xCoord = (i) => aniosEgreso.length > 1
                ? padL + (i / (aniosEgreso.length - 1)) * plotW
                : padL + plotW / 2;
            const yCoord = (v) => padT + plotH - (Math.min(v, maxY) / maxY) * plotH;

            let gridHtml = '';
            for (let g = 0; g <= 4; g++) {
                const valG = g * pasoGrid;
                const yG = yCoord(valG);
                gridHtml += `
                    <line x1="${padL}" y1="${yG.toFixed(1)}" x2="${W - padR}" y2="${yG.toFixed(1)}" stroke="rgba(22, 48, 114, 0.08)" stroke-dasharray="${g === 0 ? 'none' : '4 4'}" stroke-width="1"></line>
                    <text x="${padL - 10}" y="${(yG + 4).toFixed(1)}" text-anchor="end" fill="#64748B" font-size="11" font-weight="600">${valG.toLocaleString('es-MX')}</text>
                `;
            }

            let areasHtml = '';
            let linesHtml = '';
            let dotsHtml = '';

            activas.forEach((s) => {
                const pts = s.valores.map((v, idx) => ({ x: xCoord(idx), y: yCoord(v), v, idx }));
                const pathLine = construirCurvaSuave(pts);
                const pathArea = `${pathLine} L ${pts[pts.length - 1].x.toFixed(1)} ${(padT + plotH).toFixed(1)} L ${pts[0].x.toFixed(1)} ${(padT + plotH).toFixed(1)} Z`;

                areasHtml += `<path d="${pathArea}" fill="${s.hex}" fill-opacity="${activas.length === 1 ? '0.16' : '0.09'}"></path>`;
                linesHtml += `<path d="${pathLine}" fill="none" stroke="${s.hex}" stroke-width="2.8" stroke-linecap="round" stroke-linejoin="round"></path>`;

                pts.forEach(p => {
                    const esSeleccionado = p.idx === indiceAnioSeleccionado;
                    dotsHtml += `
                        <circle class="b15-ts-dot" data-year-idx="${p.idx}" cx="${p.x.toFixed(1)}" cy="${p.y.toFixed(1)}" r="${esSeleccionado ? '5.5' : '3.2'}" fill="#FFFFFF" stroke="${s.hex}" stroke-width="${esSeleccionado ? '3' : '2'}" style="transition: r 0.15s ease;"></circle>
                    `;
                });
            });

            const xSel = xCoord(indiceAnioSeleccionado);
            let xAxisHtml = '';
            let hitAreasHtml = '';
            const stepW = aniosEgreso.length > 1 ? plotW / (aniosEgreso.length - 1) : plotW;

            aniosEgreso.forEach((anio, idx) => {
                const x = xCoord(idx);
                const esPrimero = idx === 0;
                const esUltimo = idx === aniosEgreso.length - 1;
                const cercaExtremos = (!esPrimero && anio - anioIni <= 2) || (!esUltimo && anioFin - anio <= 2);
                const mostrarEtiqueta = esPrimero || esUltimo || (!cercaExtremos && anio % 5 === 0);
                if (mostrarEtiqueta) {
                    const activo = idx === indiceAnioSeleccionado;
                    xAxisHtml += `
                        <text class="b15-ts-xlabel" data-year-idx="${idx}" x="${x.toFixed(1)}" y="${H - 12}" text-anchor="middle" fill="${activo ? '#163072' : '#64748B'}" font-size="${activo ? '12' : '11'}" font-weight="${activo ? '800' : '600'}" style="cursor: pointer;">${anio}</text>
                    `;
                }
                const hitX = Math.max(padL, x - stepW / 2);
                const hitW = Math.min(stepW, W - padR - hitX);
                hitAreasHtml += `
                    <rect class="b15-ts-hit" data-year-idx="${idx}" x="${hitX.toFixed(1)}" y="${padT}" width="${Math.max(10, hitW).toFixed(1)}" height="${plotH + padB}" fill="transparent" style="cursor: pointer;"></rect>
                `;
            });

            const svgHtml = `
                <svg viewBox="0 0 ${W} ${H}" style="width: 100%; min-width: 640px; height: auto; display: block; user-select: none;">
                    ${gridHtml}
                    <line class="b15-ts-guide" x1="${xSel.toFixed(1)}" y1="${padT}" x2="${xSel.toFixed(1)}" y2="${padT + plotH}" stroke="rgba(22, 48, 114, 0.28)" stroke-width="1.5" stroke-dasharray="3 3"></line>
                    ${areasHtml}
                    ${linesHtml}
                    ${dotsHtml}
                    ${xAxisHtml}
                    ${hitAreasHtml}
                </svg>
            `;

            setSafeHTML(tsChartWrap, svgHtml);
            actualizarDetalleAnio(indiceAnioSeleccionado, activas);

            const seleccionarAnio = (nuevoIdx) => {
                if (nuevoIdx === indiceAnioSeleccionado || nuevoIdx < 0 || nuevoIdx >= aniosEgreso.length) return;
                indiceAnioSeleccionado = nuevoIdx;
                const nuevaX = xCoord(indiceAnioSeleccionado);
                const guide = tsChartWrap.querySelector('.b15-ts-guide');
                if (guide) {
                    guide.setAttribute('x1', nuevaX.toFixed(1));
                    guide.setAttribute('x2', nuevaX.toFixed(1));
                }
                tsChartWrap.querySelectorAll('.b15-ts-dot').forEach(dot => {
                    const esSel = Number(dot.getAttribute('data-year-idx')) === indiceAnioSeleccionado;
                    dot.setAttribute('r', esSel ? '5.5' : '3.2');
                    dot.setAttribute('stroke-width', esSel ? '3' : '2');
                });
                tsChartWrap.querySelectorAll('.b15-ts-xlabel').forEach(lbl => {
                    const esSel = Number(lbl.getAttribute('data-year-idx')) === indiceAnioSeleccionado;
                    lbl.setAttribute('fill', esSel ? '#163072' : '#64748B');
                    lbl.setAttribute('font-weight', esSel ? '800' : '600');
                    lbl.setAttribute('font-size', esSel ? '12' : '11');
                });
                actualizarDetalleAnio(indiceAnioSeleccionado, activas);
            };

            tsChartWrap.querySelectorAll('.b15-ts-hit').forEach(rect => {
                const idx = Number(rect.getAttribute('data-year-idx'));
                rect.addEventListener('mouseenter', () => seleccionarAnio(idx));
                rect.addEventListener('click', () => seleccionarAnio(idx));
            });
        };

        tsFilterBtns.forEach(btn => {
            btn.addEventListener('click', () => {
                filtroActivo = btn.getAttribute('data-ts-level') || 'todos';
                tsFilterBtns.forEach(b => b.classList.toggle('active', b === btn));
                renderSerieTiempo();
            });
        });

        renderSerieTiempo();
    }

    // 5c. Modal de Desglose de Egresados por Escuela y Nivel
    const modalB15 = document.getElementById('modalB15Egresados');
    const closeModalB15 = document.getElementById('close-modal-b15-egresados');
    const openBtnsB15 = [
        document.getElementById('open-modal-b15-egresados-card'),
        document.getElementById('open-modal-b15-egresados')
    ].filter(Boolean);

    if (modalB15) {
        const abrirModalB15 = () => {
            modalB15.classList.add('open');
            syncModalScrollLock();
        };
        const cerrarModalB15 = () => {
            modalB15.classList.remove('open');
            syncModalScrollLock();
        };

        openBtnsB15.forEach(btn => btn.addEventListener('click', abrirModalB15));
        if (closeModalB15) closeModalB15.addEventListener('click', cerrarModalB15);
        modalB15.addEventListener('click', function(e) {
            if (e.target === this) cerrarModalB15();
        });
        document.addEventListener('keydown', (e) => {
            if (e.key === 'Escape' && modalB15.classList.contains('open')) cerrarModalB15();
        });

        const modalFiltersEl = document.getElementById('b15-modal-filters');
        const modalSearchEl = document.getElementById('b15-modal-search');
        const modalViewBtns = document.querySelectorAll('#b15-modal-view-toggle .segment-btn');
        const tablaB15 = document.getElementById('tablaB15Egresados');
        const theadB15 = document.getElementById('b15-modal-thead');
        const tbodyB15 = document.getElementById('b15-modal-tbody');

        let modalNivel = 'todos';
        let modalVista = 'escuelas';
        let modalBusqueda = '';
        const escuelasExpandidas = new Set();

        const normBusqueda = (s) => String(s || '')
            .toLowerCase()
            .normalize('NFD')
            .replace(/[\u0300-\u036f]/g, '');

        const obtenerEscuelasFiltradas = () => {
            const q = normBusqueda(modalBusqueda.trim());
            return escuelasEgresados.filter(esc => {
                if (modalNivel !== 'todos' && esc.nivelId !== modalNivel) return false;
                if (q && !normBusqueda(esc.nombre).includes(q)) return false;
                return true;
            });
        };

        const renderFiltrosModal = () => {
            if (!modalFiltersEl) return;
            const opciones = [
                { id: 'todos', label: 'Todos', count: escuelasEgresados.length },
                ...NIVELES_CFG.map(c => ({
                    id: c.id,
                    label: c.label,
                    count: escuelasEgresados.filter(e => e.nivelId === c.id).length
                }))
            ];
            const html = opciones.map(op => `
                <a href="#" role="button" class="segment-btn ${modalNivel === op.id ? 'active' : ''}" data-b15-modal-nivel="${op.id}">
                    ${escapeHTML(op.label)} (${op.count})
                </a>
            `).join('');
            setSafeHTML(modalFiltersEl, html);

            modalFiltersEl.querySelectorAll('[data-b15-modal-nivel]').forEach(btn => {
                btn.addEventListener('click', (e) => {
                    e.preventDefault();
                    modalNivel = btn.getAttribute('data-b15-modal-nivel') || 'todos';
                    renderFiltrosModal();
                    renderTablaModal();
                });
            });
        };

        const renderTablaModal = () => {
            if (!theadB15 || !tbodyB15 || !tablaB15) return;
            const lista = obtenerEscuelasFiltradas();

            if (modalVista === 'escuelas') {
                tablaB15.classList.remove('is-matrix');
                setSafeHTML(theadB15, `
                    <tr>
                        <th style="width: 120px;">NIVEL</th>
                        <th style="width: auto; white-space: normal;">ESCUELA INCORPORADA</th>
                        <th style="width: 170px; text-align: center;">INCORPORACIÓN</th>
                        <th style="width: 130px; text-align: center;">EGRESOS</th>
                        <th class="text-right" style="width: 130px;">TOTAL</th>
                        <th style="width: 115px; text-align: center;">DESGLOSE</th>
                    </tr>
                `);

                if (!lista.length) {
                    setSafeHTML(tbodyB15, `
                        <tr><td colspan="6" style="text-align: center; padding: 28px; color: var(--text-muted);">No se encontraron escuelas con los filtros seleccionados.</td></tr>
                    `);
                    return;
                }

                const ordenadas = [...lista].sort((a, b) => b.total - a.total);
                const totalVisible = ordenadas.reduce((acc, e) => acc + e.total, 0);

                let rowsHtml = ordenadas.map(esc => {
                    const key = `${esc.nivelId}::${esc.nombre}`;
                    const expandida = escuelasExpandidas.has(key);
                    const periodoEgreso = esc.minYear && esc.maxYear
                        ? (esc.minYear === esc.maxYear ? `${esc.minYear}` : `${esc.minYear} – ${esc.maxYear}`)
                        : 'Sin egresos aún';
                    const statusBadge = esc.tienePeriodoInc
                        ? `<span class="b15-status-badge ${esc.vigente ? 'b15-status-badge--active' : 'b15-status-badge--ended'}">${esc.vigente ? 'Vigente' : 'Histórica'}</span>`
                        : '';

                    let html = `
                        <tr>
                            <td>
                                <span class="b15-level-badge" style="color: ${esc.hex}; background: ${esc.badgeBg};">
                                    ${escapeHTML(esc.nivelLabel)}
                                </span>
                            </td>
                            <td style="white-space: normal; font-weight: 600; color: var(--text-primary);">${escapeHTML(esc.nombre)}</td>
                            <td style="text-align: center;">
                                <div style="display: inline-flex; flex-direction: column; align-items: center; gap: 3px;">
                                    <span style="color: var(--uaa-navy); font-weight: 700; font-size: 12.5px;">${escapeHTML(esc.periodoInc)}</span>
                                    ${statusBadge}
                                </div>
                            </td>
                            <td style="text-align: center; color: var(--text-secondary); font-weight: 600;">${periodoEgreso}</td>
                            <td class="text-right" style="font-weight: 800; color: var(--uaa-navy);">${esc.total.toLocaleString('es-MX')}</td>
                            <td style="text-align: center;">
                                <a href="#" role="button" class="b15-expand-btn ${expandida ? 'active' : ''} ${esc.porAnio.size === 0 ? 'is-disabled' : ''}" data-expand-key="${escapeHTML(key)}" aria-expanded="${expandida ? 'true' : 'false'}">
                                    ${expandida ? 'Ocultar' : 'Ver años'}
                                </a>
                            </td>
                        </tr>
                    `;

                    if (expandida && esc.porAnio.size > 0) {
                        const aniosEsc = Array.from(esc.porAnio.entries()).sort((a, b) => a[0] - b[0]);
                        const chips = aniosEsc.map(([yr, cnt]) => `
                            <div class="b15-year-chip">
                                <span>${yr}</span>
                                <strong>${cnt.toLocaleString('es-MX')}</strong>
                            </div>
                        `).join('');
                        html += `
                            <tr class="b15-school-years-row">
                                <td colspan="6">
                                    <div style="font-size: 12px; color: var(--text-secondary); margin-bottom: 10px;">
                                        <strong>Incorporación:</strong> ${escapeHTML(esc.periodoInc)} ${esc.tienePeriodoInc ? `(${esc.vigente ? 'Vigente a la actualidad' : 'Desincorporada'})` : ''} &nbsp;•&nbsp;
                                        <strong>Primer egreso registrado:</strong> ${esc.minYear} &nbsp;•&nbsp;
                                        <strong>Último egreso:</strong> ${esc.maxYear}
                                    </div>
                                    <div class="b15-school-years-grid">${chips}</div>
                                </td>
                            </tr>
                        `;
                    }
                    return html;
                }).join('');

                rowsHtml += `
                    <tr style="background: rgba(22, 48, 114, 0.06); font-weight: 800;">
                        <td colspan="4" style="color: var(--uaa-navy);">Total (${ordenadas.length} escuelas mostradas)</td>
                        <td class="text-right" style="color: var(--uaa-navy); font-size: 15px;">${totalVisible.toLocaleString('es-MX')}</td>
                        <td></td>
                    </tr>
                `;
                setSafeHTML(tbodyB15, rowsHtml);

                tbodyB15.querySelectorAll('[data-expand-key]').forEach(btn => {
                    btn.addEventListener('click', (e) => {
                        e.preventDefault();
                        const key = btn.getAttribute('data-expand-key');
                        if (!key || btn.classList.contains('is-disabled')) return;
                        if (escuelasExpandidas.has(key)) escuelasExpandidas.delete(key);
                        else escuelasExpandidas.add(key);
                        renderTablaModal();
                    });
                });
            } else {
                // Vista Matriz por Año (Año Egreso × Escuelas)
                tablaB15.classList.add('is-matrix');
                if (!lista.length) {
                    setSafeHTML(theadB15, `<tr><th>AÑO EGRESO</th></tr>`);
                    setSafeHTML(tbodyB15, `<tr><td style="text-align: center; padding: 28px; color: var(--text-muted);">No se encontraron escuelas con los filtros seleccionados.</td></tr>`);
                    return;
                }

                const headCols = lista.map(esc => `
                    <th class="text-right" title="${escapeHTML(esc.nombre)} (${escapeHTML(esc.nivelLabel)} • Inc. ${escapeHTML(esc.periodoInc)})" style="max-width: 170px; white-space: normal; vertical-align: bottom; line-height: 1.25;">
                        <div style="font-size: 10px; font-weight: 700; color: ${esc.hex}; margin-bottom: 2px;">${escapeHTML(esc.nivelLabel)}</div>
                        ${escapeHTML(esc.nombre)}
                        ${esc.tienePeriodoInc ? `<div style="font-size: 10px; font-weight: 500; color: var(--text-muted); margin-top: 3px;">Inc. ${escapeHTML(esc.periodoInc)}</div>` : ''}
                    </th>
                `).join('');
                setSafeHTML(theadB15, `
                    <tr>
                        <th>AÑO EGRESO</th>
                        <th class="text-right">TOTAL</th>
                        ${headCols}
                    </tr>
                `);

                const totalGeneral = lista.reduce((acc, e) => acc + e.total, 0);
                const totalRowCols = lista.map(e => `<td class="text-right" style="font-weight: 800; color: var(--uaa-navy);">${e.total.toLocaleString('es-MX')}</td>`).join('');
                let rowsHtml = `
                    <tr style="background: rgba(22, 48, 114, 0.06);">
                        <td>Total histórico</td>
                        <td class="text-right" style="font-weight: 800; color: var(--uaa-navy);">${totalGeneral.toLocaleString('es-MX')}</td>
                        ${totalRowCols}
                    </tr>
                `;

                const aniosDesc = [...aniosEgreso].sort((a, b) => b - a);
                aniosDesc.forEach(anio => {
                    const sumaAnio = lista.reduce((acc, esc) => acc + (esc.porAnio.get(anio) || 0), 0);
                    if (sumaAnio === 0) return;
                    const celdas = lista.map(esc => {
                        const v = esc.porAnio.get(anio) || 0;
                        return `<td class="text-right" style="${v > 0 ? 'color: var(--text-primary); font-weight: 600;' : 'color: var(--text-muted); opacity: 0.45;'}">${v > 0 ? v.toLocaleString('es-MX') : '—'}</td>`;
                    }).join('');
                    rowsHtml += `
                        <tr>
                            <td>${anio}</td>
                            <td class="text-right" style="font-weight: 800; color: var(--uaa-navy);">${sumaAnio.toLocaleString('es-MX')}</td>
                            ${celdas}
                        </tr>
                    `;
                });

                setSafeHTML(tbodyB15, rowsHtml);
            }
        };

        if (modalSearchEl) {
            modalSearchEl.addEventListener('input', (e) => {
                modalBusqueda = e.target.value || '';
                renderTablaModal();
            });
        }

        modalViewBtns.forEach(btn => {
            btn.addEventListener('click', () => {
                modalVista = btn.getAttribute('data-b15-view') || 'escuelas';
                modalViewBtns.forEach(b => b.classList.toggle('active', b === btn));
                renderTablaModal();
            });
        });

        renderFiltrosModal();
        renderTablaModal();
    }

    // 5d. Modal Camino Histórico de Incorporación de Instituciones (1968 - 2026)
    const modalTrayectoria = document.getElementById('modalB15Trayectoria');
    const openTrayectoriaBtn = document.getElementById('open-modal-b15-trayectoria');
    const closeTrayectoriaBtn = document.getElementById('close-modal-b15-trayectoria');

    if (modalTrayectoria && openTrayectoriaBtn) {
        const abrirTrayectoria = () => {
            modalTrayectoria.classList.add('open');
            syncModalScrollLock();
        };
        const cerrarTrayectoria = () => {
            modalTrayectoria.classList.remove('open');
            syncModalScrollLock();
        };

        openTrayectoriaBtn.addEventListener('click', abrirTrayectoria);
        if (closeTrayectoriaBtn) closeTrayectoriaBtn.addEventListener('click', cerrarTrayectoria);
        modalTrayectoria.addEventListener('click', function(e) {
            if (e.target === this) cerrarTrayectoria();
        });
        document.addEventListener('keydown', (e) => {
            if (e.key === 'Escape' && modalTrayectoria.classList.contains('open')) cerrarTrayectoria();
        });

        const escuelasConAnioInicio = escuelasEgresados.filter(e => e.startYear && e.startYear >= 1900);
        const kpisEl = document.getElementById('b15-trayectoria-kpis');
        const svgWrapEl = document.getElementById('b15-trayectoria-svg-wrap');
        const yearDetailEl = document.getElementById('b15-trayectoria-year-detail');
        const timelineEl = document.getElementById('b15-trayectoria-timeline');

        if (escuelasConAnioInicio.length > 0 && svgWrapEl && timelineEl) {
            const minIncYear = Math.min(...escuelasConAnioInicio.map(e => e.startYear), anioInicio || 1968);
            const maxIncYear = Math.max(anioFinal, 2026);
            const aniosCamino = [];
            for (let y = minIncYear; y <= maxIncYear; y++) aniosCamino.push(y);

            const altasPorAnio = new Map();
            const bajasPorAnio = new Map();
            escuelasConAnioInicio.forEach(esc => {
                if (!altasPorAnio.has(esc.startYear)) altasPorAnio.set(esc.startYear, []);
                altasPorAnio.get(esc.startYear).push(esc);
                if (esc.endYear && esc.endYear >= esc.startYear && esc.endYear <= maxIncYear) {
                    if (!bajasPorAnio.has(esc.endYear)) bajasPorAnio.set(esc.endYear, []);
                    bajasPorAnio.get(esc.endYear).push(esc);
                }
            });

            let activasAcum = 0;
            const serieCamino = aniosCamino.map(y => {
                const altas = altasPorAnio.get(y) || [];
                const bajas = bajasPorAnio.get(y) || [];
                activasAcum = Math.max(0, activasAcum + altas.length - bajas.length);
                return { anio: y, altas, bajas, activas: activasAcum };
            });

            const totalHistoricoInc = escuelasEgresados.length;
            const totalBajas = escuelasConAnioInicio.filter(e => e.endYear !== null).length;
            const totalVigentes = escuelasEgresados.filter(e => e.vigente).length;

            if (kpisEl) {
                setSafeHTML(kpisEl, `
                    <div class="b15-trayectoria-kpi">
                        <span>Periodo recorrido</span>
                        <strong>${minIncYear} – ${maxIncYear}</strong>
                    </div>
                    <div class="b15-trayectoria-kpi">
                        <span>Total histórico</span>
                        <strong>${totalHistoricoInc}</strong>
                    </div>
                    <div class="b15-trayectoria-kpi">
                        <span>Desincorporadas</span>
                        <strong style="color: var(--uaa-magenta);">${totalBajas}</strong>
                    </div>
                    <div class="b15-trayectoria-kpi">
                        <span>Vigentes (${maxIncYear})</span>
                        <strong style="color: #0f766e;">${totalVigentes}</strong>
                    </div>
                `);
            }

            let idxSelCamino = serieCamino.length - 1;
            const W = 940;
            const H = 240;
            const padL = 46;
            const padR = 22;
            const padT = 20;
            const padB = 34;
            const plotW = W - padL - padR;
            const plotH = H - padT - padB;
            const maxActivas = Math.max(...serieCamino.map(d => d.activas), 5);
            const yTop = Math.ceil((maxActivas * 1.15) / 5) * 5;
            const xAt = (i) => serieCamino.length > 1 ? padL + (i / (serieCamino.length - 1)) * plotW : padL + plotW / 2;
            const yAt = (v) => padT + plotH - (v / yTop) * plotH;

            let gridHtml = '';
            for (let g = 0; g <= 4; g++) {
                const val = Math.round((yTop / 4) * g);
                const y = yAt(val);
                gridHtml += `
                    <line x1="${padL}" y1="${y.toFixed(1)}" x2="${W - padR}" y2="${y.toFixed(1)}" stroke="rgba(22,48,114,0.08)" stroke-dasharray="${g === 0 ? 'none' : '4 4'}"></line>
                    <text x="${padL - 8}" y="${(y + 4).toFixed(1)}" text-anchor="end" fill="#64748B" font-size="11" font-weight="600">${val}</text>
                `;
            }

            // Línea escalonada de activas + marcadores de altas/bajas
            let pathD = '';
            serieCamino.forEach((d, i) => {
                const x = xAt(i);
                const y = yAt(d.activas);
                if (i === 0) pathD += `M ${x.toFixed(1)} ${y.toFixed(1)}`;
                else {
                    const prevY = yAt(serieCamino[i - 1].activas);
                    pathD += ` L ${x.toFixed(1)} ${prevY.toFixed(1)} L ${x.toFixed(1)} ${y.toFixed(1)}`;
                }
            });
            const areaD = `${pathD} L ${xAt(serieCamino.length - 1).toFixed(1)} ${(padT + plotH).toFixed(1)} L ${xAt(0).toFixed(1)} ${(padT + plotH).toFixed(1)} Z`;

            let eventsHtml = '';
            let xLabelsHtml = '';
            let hitsHtml = '';
            const stepW = serieCamino.length > 1 ? plotW / (serieCamino.length - 1) : plotW;

            serieCamino.forEach((d, i) => {
                const x = xAt(i);
                const y = yAt(d.activas);
                if (d.altas.length > 0) {
                    eventsHtml += `<circle cx="${x.toFixed(1)}" cy="${y.toFixed(1)}" r="4.8" fill="#0f766e" stroke="#fff" stroke-width="1.6"></circle>`;
                }
                if (d.bajas.length > 0) {
                    eventsHtml += `<circle cx="${x.toFixed(1)}" cy="${(y + (d.altas.length > 0 ? 7 : 0)).toFixed(1)}" r="4.4" fill="#BE0068" stroke="#fff" stroke-width="1.5"></circle>`;
                }

                const esExtremo = i === 0 || i === serieCamino.length - 1;
                const cercaExtremo = (!esExtremo && d.anio - minIncYear <= 2) || (i !== serieCamino.length - 1 && maxIncYear - d.anio <= 2);
                if (esExtremo || (!cercaExtremo && d.anio % 5 === 0)) {
                    xLabelsHtml += `<text x="${x.toFixed(1)}" y="${H - 10}" text-anchor="middle" fill="#64748B" font-size="11" font-weight="600">${d.anio}</text>`;
                }

                const hitX = Math.max(padL, x - stepW / 2);
                const hitW = Math.min(stepW, W - padR - hitX);
                hitsHtml += `<rect class="b15-tr-hit" data-tr-idx="${i}" x="${hitX.toFixed(1)}" y="${padT}" width="${Math.max(8, hitW).toFixed(1)}" height="${plotH + padB}" fill="transparent" style="cursor:pointer;"></rect>`;
            });

            const xSel = xAt(idxSelCamino);
            setSafeHTML(svgWrapEl, `
                <svg viewBox="0 0 ${W} ${H}" style="width: 100%; min-width: 640px; height: auto; display: block; user-select: none;">
                    ${gridHtml}
                    <line class="b15-tr-guide" x1="${xSel.toFixed(1)}" y1="${padT}" x2="${xSel.toFixed(1)}" y2="${padT + plotH}" stroke="rgba(22,48,114,0.3)" stroke-width="1.5" stroke-dasharray="3 3"></line>
                    <path d="${areaD}" fill="#163072" fill-opacity="0.1"></path>
                    <path d="${pathD}" fill="none" stroke="#163072" stroke-width="2.5" stroke-linejoin="round"></path>
                    ${eventsHtml}
                    ${xLabelsHtml}
                    ${hitsHtml}
                </svg>
            `);

            const actualizarDetalleCamino = (idx) => {
                if (!yearDetailEl) return;
                const d = serieCamino[idx];
                if (!d) return;
                const altasChips = d.altas.map(e => `<span class="b15-tr-chip b15-tr-chip--in">+ ${escapeHTML(e.nombre)} (${escapeHTML(e.nivelLabel)})</span>`).join('');
                const bajasChips = d.bajas.map(e => `<span class="b15-tr-chip b15-tr-chip--out">− ${escapeHTML(e.nombre)} (${escapeHTML(e.nivelLabel)})</span>`).join('');
                const sinMovs = !altasChips && !bajasChips
                    ? `<span style="font-size: 12.5px; color: var(--text-muted);">Sin incorporaciones ni bajas registradas en este año.</span>`
                    : '';

                setSafeHTML(yearDetailEl, `
                    <div style="display: flex; align-items: center; gap: 12px;">
                        <div style="background: var(--uaa-navy); color: #fff; padding: 6px 14px; border-radius: 10px; text-align: center;">
                            <div style="font-size: 10px; text-transform: uppercase; opacity: 0.85;">Año</div>
                            <div style="font-size: 18px; font-weight: 800; line-height: 1.1;">${d.anio}</div>
                        </div>
                        <div>
                            <div style="font-size: 11px; font-weight: 700; text-transform: uppercase; color: var(--text-secondary);">Escuelas activas al cierre</div>
                            <div style="font-size: 20px; font-weight: 800; color: var(--uaa-navy);">${d.activas} instituciones</div>
                        </div>
                    </div>
                    <div class="b15-tr-events" style="flex: 1; justify-content: flex-end;">
                        ${altasChips}${bajasChips}${sinMovs}
                    </div>
                `);
            };

            actualizarDetalleCamino(idxSelCamino);

            svgWrapEl.querySelectorAll('.b15-tr-hit').forEach(rect => {
                const idx = Number(rect.getAttribute('data-tr-idx'));
                const selectFn = () => {
                    idxSelCamino = idx;
                    const guide = svgWrapEl.querySelector('.b15-tr-guide');
                    const nx = xAt(idx);
                    if (guide) {
                        guide.setAttribute('x1', nx.toFixed(1));
                        guide.setAttribute('x2', nx.toFixed(1));
                    }
                    actualizarDetalleCamino(idx);
                };
                rect.addEventListener('mouseenter', selectFn);
                rect.addEventListener('click', selectFn);
            });

            // Camino cronológico paso a paso (solo años con movimientos + año actual)
            const hitos = serieCamino.filter((d, i) => d.altas.length > 0 || d.bajas.length > 0 || i === serieCamino.length - 1);
            const hitosHtml = hitos.map(d => {
                const altasChips = d.altas.map(e => `<span class="b15-tr-chip b15-tr-chip--in">+ ${escapeHTML(e.nombre)} (${escapeHTML(e.nivelLabel)})</span>`).join('');
                const bajasChips = d.bajas.map(e => `<span class="b15-tr-chip b15-tr-chip--out">− ${escapeHTML(e.nombre)} (${escapeHTML(e.nivelLabel)})</span>`).join('');
                const cierre = (!altasChips && !bajasChips)
                    ? `<span style="font-size: 12.5px; color: var(--text-secondary);">Cierre del periodo con <strong>${totalVigentes}</strong> instituciones incorporadas vigentes.</span>`
                    : '';
                return `
                    <div class="b15-tr-step">
                        <div class="b15-tr-step-head">
                            <span class="b15-tr-year">${d.anio}</span>
                            <span class="b15-tr-net">${d.activas} activas</span>
                        </div>
                        <div class="b15-tr-events">${altasChips}${bajasChips}${cierre}</div>
                    </div>
                `;
            }).join('');
            setSafeHTML(timelineEl, hitosHtml);
        }
    }

    // 6. Enlace al directorio (TARJETA 1 LINK; se busca la URL en cualquier columna de la fila)
    const filaLink = textos['TARJETA 1 LINK'];
    const enlace = filaLink
        ? [filaLink.b, filaLink.c].find(c => /^(?:https?:\/\/|www\.)/i.test(c)) || ''
        : '';
    const cta = document.getElementById('b15-cta');
    const destino = /^www\./i.test(enlace) ? `https://${enlace}` : enlace;
    const href = destino ? safeUrl(destino) : '';
    if (href && href !== '#') {
        document.getElementById('b15-link').href = href;
    } else if (cta) {
        cta.style.display = 'none';
    }

    // =========================================================================
    // DETONADOR DE ANIMACIONES
    // =========================================================================
    setTimeout(() => {
        const cardsContainer = document.getElementById('bloque-15-cards');
        if (!cardsContainer) return;

        cardsContainer.querySelectorAll('.counter').forEach(c => {
            const target = parseFloat(c.getAttribute('data-target') || 0);
            animarDato(c, target);
        });

        cardsContainer.querySelectorAll('.donut-segment').forEach(seg => {
            seg.style.strokeDasharray = seg.getAttribute('data-dash');
        });

        if (escuelas) escuelas.classList.add('is-visible');
    }, 50);

    })
    .catch(error => {
    console.error('Detalle del error en Bloque 15:', error);
    });
});

// =========================================================================
// AUTOMATIZACIÓN BLOQUE 16: OTROS DATOS (CORRECCIÓN ESTRICTA DE TÍTULOS)
// =========================================================================
window.addEventListener('DOMContentLoaded', () => {
const fetchRangoFila = (sheetName, rango) => {
    if (USE_LOCAL_XLSX) return Promise.resolve([]);
    return fetch(`${getCsvUrl(sheetName)}&range=${encodeURIComponent(rango)}&headers=0`)
        .then(res => (res.ok ? res.text() : ''))
        .then(csv => (csv ? parseCSV(csv) : []))
        .catch(() => []);
};

Promise.all([
    fetchSheetData('15_Otros'),
    fetchRangoFila('15_Otros', 'A38:Z38')
]).then(async ([data, fila38Data]) => {
    let datos = {};
    let desgloseFeria = [];
    const bibliotecas = { 'TITULOS': [], 'VOLUMENES': [] };
    let bibliotecaConclInicio = '';
    let bibliotecaConclFin = '';
    let filaConclusionIdx = -1;

    const parseDecimal = (val) => parseFloat(String(val).replace(/[^\d.-]/g, '')) || 0;
    const normalizarClave = (val) => String(val || '').trim().toUpperCase().normalize("NFD").replace(/[\u0300-\u036f]/g, '');

    for (let i = 0; i < data.length; i++) {
        const row = data[i];
        // Validar que la fila exista y tenga al menos hasta la columna C (índice 2)
        if (!row || row.length < 3) continue; 

        const colA = normalizarClave(row[0]);
        const colBTipo = normalizarClave(row[1]);
        const colCNodo = String(row[2] || '').trim();
        const colDValor = String(row[3] || '').trim();
        if (colA === 'BIBLIOTECA' && (colBTipo === 'TITULOS' || colBTipo === 'VOLUMENES') && colCNodo && colDValor) {
            bibliotecas[colBTipo].push({ campus: colCNodo, cantidad: parseDecimal(colDValor) });
            continue;
        }
        if (colA === 'BIBLIOTECA' && colBTipo === 'CONCLUSION' && colCNodo) {
            filaConclusionIdx = i + 1;
            bibliotecaConclInicio = colCNodo;
            bibliotecaConclFin = row.slice(3).map(valor => String(valor || '').trim()).filter(Boolean).join(' ');
            continue;
        }

        // Limpieza estricta: un solo espacio entre palabras, sin acentos, todo mayúsculas
        let colB = String(row[1] || '')
        .trim()
        .toUpperCase()
        .normalize("NFD")
        .replace(/[\u0300-\u036f]/g, "")
        .replace(/\s+/g, ' '); 
        
        let colC = String(row[2] || '').trim();
        let colD = String(row[3] || '').trim(); // Columna D
        let colE = String(row[4] || '').trim(); // Columna E (URLs)

        if (colB === 'CONCEPTO' || colB === '') continue;

        // Asignación con coincidencia exacta para evitar falsos positivos
        if (colB === 'PRIMERA LINEA') {
        datos['TAG'] = colC;
        } else if (colB === 'LINEA PRINCIPAL') {
        datos['TITLE'] = colC;
        } else if (colB === 'DESGLOSE') {
        desgloseFeria.push({ material: colC, kilos: parseDecimal(colD), img: colE });
        } else {
        datos[colB] = colC; 
        }
    }

    // Google Sheets (gviz/tq) omite textos en la columna D cuando la mayoría de la columna son números.
    // Se recupera C38 y D38 directamente del rango de esa fila.
    if (!bibliotecaConclInicio || !bibliotecaConclFin) {
        let filaRango = (fila38Data && fila38Data[0]) || [];
        if ((!filaRango.length || normalizarClave(filaRango[1]) !== 'CONCLUSION') && filaConclusionIdx > 0 && filaConclusionIdx !== 38) {
            const extraData = await fetchRangoFila('15_Otros', `A${filaConclusionIdx}:Z${filaConclusionIdx}`);
            if (extraData && extraData[0]) filaRango = extraData[0];
        }
        if (filaRango.length >= 3) {
            if (!bibliotecaConclInicio && String(filaRango[2] || '').trim()) {
                bibliotecaConclInicio = String(filaRango[2] || '').trim();
            }
            if (!bibliotecaConclFin) {
                bibliotecaConclFin = filaRango.slice(3).map(valor => String(valor || '').trim()).filter(Boolean).join(' ');
            }
        }
    }

    const b16 = document.getElementById('bloque-16-cards');
    if (!b16) return;

    // 1. Textos Generales 
    document.getElementById('b16-tag-text').innerText = datos['TAG'] || 'OTROS DATOS';
    document.getElementById('b16-title').innerText = datos['TITLE'] || 'Sobre nuestra Universidad';

    // 2. Sistema Bibliotecario: detalle por sede y totales de títulos y volúmenes.
    const bibliotecasCard = document.getElementById('b16-bibliotecas-card');
    const bibliotecasDesglose = document.getElementById('b16-bibliotecas-desglose');
    const bibliotecasConcl = document.getElementById('b16-bibliotecas-concl');
    const totalTitulos = bibliotecas['TITULOS'].reduce((total, item) => total + item.cantidad, 0);
    const totalVolumenes = bibliotecas['VOLUMENES'].reduce((total, item) => total + item.cantidad, 0);
    const formatoBiblioteca = (numero) => numero.toLocaleString('es-MX', { maximumFractionDigits: 0 });
    if (bibliotecasCard && bibliotecasDesglose && (bibliotecas['TITULOS'].length || bibliotecas['VOLUMENES'].length)) {
        const iconoTitulos = `<svg viewBox="0 0 48 48" width="40" height="40" fill="none" stroke="var(--uaa-magenta)" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" style="flex-shrink: 0;"><path d="M38 8H11a4 4 0 0 0 0 8h27Z" fill="rgba(224,0,90,.08)"></path><path d="M38 8a4 4 0 0 1 0 8M15 12h21"></path><path d="M10 20h27a4 4 0 0 1 0 8H10Z" fill="rgba(224,0,90,.16)"></path><path d="M10 20a4 4 0 0 0 0 8M12 24h21"></path><path d="M38 32H11a4 4 0 0 0 0 8h27Z" fill="rgba(224,0,90,.08)"></path><path d="M38 32a4 4 0 0 1 0 8M15 36h21"></path></svg>`;
        const iconoVolumenes = `<svg viewBox="0 0 48 48" width="40" height="40" fill="none" stroke="var(--uaa-magenta)" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" style="flex-shrink: 0;"><path d="M4 41h40" stroke-width="3"></path><rect x="7" y="13" width="7" height="28" rx="1.2" fill="rgba(224,0,90,.16)"></rect><path d="M7 18h7M7 35h7"></path><rect x="16" y="8" width="7" height="33" rx="1.2" fill="rgba(224,0,90,.08)"></rect><path d="M16 13h7M16 35h7"></path><rect x="25" y="15" width="6" height="26" rx="1.2" fill="rgba(224,0,90,.16)"></rect><path d="M25 20h6"></path><path d="M32.5 14.2l5.8-1.5 6.2 26.6-5.8 1.5Z" fill="rgba(224,0,90,.08)"></path><path d="M33.6 19l5.8-1.5"></path></svg>`;
        const iconoConclusion = `<svg viewBox="0 0 48 48" width="40" height="40" fill="none" stroke="var(--uaa-gold-vibrant)" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" style="flex-shrink: 0;"><path d="M24 4v5M14 6.5l2.5 4M34 6.5l-2.5 4"></path><path d="M24 18c-5-3.5-11-4.5-18-3.5v23c7-1 13 0 18 3.5c5-3.5 11-4.5 18-3.5v-23c-7-1-13 0-18 3.5Z" fill="rgba(240,180,0,.16)"></path><path d="M24 18v23"></path><path d="M10.5 21c3.5-.3 6.5.4 9.5 2M10.5 27c3.5-.3 6.5.4 9.5 2M37.5 21c-3.5-.3-6.5.4-9.5 2M37.5 27c-3.5-.3-6.5.4-9.5 2" stroke-width="1.8"></path></svg>`;
        const tiposBiblioteca = [
            { key: 'TITULOS', label: 'Títulos', total: totalTitulos, icon: iconoTitulos },
            { key: 'VOLUMENES', label: 'Volúmenes', total: totalVolumenes, icon: iconoVolumenes }
        ];
        setSafeHTML(bibliotecasDesglose, tiposBiblioteca.map(tipo => {
            const filas = bibliotecas[tipo.key].map(item => `
                <div style="display: flex; justify-content: space-between; gap: 12px; padding: 10px 0; border-bottom: 1px solid rgba(22,48,114,0.1);">
                    <span style="color: var(--text-primary);">${escapeHTML(item.campus)}</span>
                    <strong style="color: var(--uaa-navy); white-space: nowrap;">${formatoBiblioteca(item.cantidad)}</strong>
                </div>`).join('');
            return `<div style="background: rgba(21,96,130,0.04); padding: 18px 20px; border-radius: 16px;">
                <h4 style="margin: 0 0 8px; color: var(--uaa-navy); display: flex; justify-content: space-between; align-items: center; gap: 12px;"><span>${tipo.label}</span>${tipo.icon}</h4>${filas}
                <div style="display: flex; justify-content: space-between; gap: 12px; padding: 14px 0 2px; color: var(--uaa-navy);">
                    <strong>Total de ${tipo.label.toLowerCase()}</strong><strong>${formatoBiblioteca(tipo.total)}</strong>
                </div></div>`;
        }).join(''));
        bibliotecasCard.style.display = '';
        if (bibliotecasConcl && (bibliotecaConclInicio || bibliotecaConclFin)) {
            const textoInicio = bibliotecaConclInicio ? `${escapeHTML(bibliotecaConclInicio)} ` : '';
            const textoFin = bibliotecaConclFin ? ` ${escapeHTML(bibliotecaConclFin)}` : '';
            setSafeHTML(
                bibliotecasConcl,
                `${iconoConclusion}<span>${textoInicio}<strong style="color: var(--uaa-navy); font-size: 22px;">${formatoBiblioteca(totalVolumenes)}</strong>${textoFin}</span>`
            );
            bibliotecasConcl.style.display = 'flex';
            bibliotecasConcl.style.alignItems = 'center';
            bibliotecasConcl.style.gap = '12px';
        }
    }

    // 3. Historias Narrativas
    const movNac = datos['NACIONAL'] || '0';
    const movInt = datos['INTERNACIONAL'] || '0';
    setSafeHTML(document.getElementById('b16-mov-desc'), `La proyección global de nuestra comunidad estudiantil se fortalece a través de los programas de intercambio. Actualmente contamos con una participación de <strong style="color: var(--uaa-navy); font-size: 30px;">${movNac}</strong> estudiantes en movilidad académica a nivel nacional y <strong style="color: var(--uaa-navy); font-size: 30px;">${movInt}</strong> estudiantes a nivel internacional.`);

    const incTot = datos['TOTAL PROYECTOS'] || '0';
    const incStart = datos['STARTUPS'] || '0';
    setSafeHTML(document.getElementById('b16-inc-desc'), `Fomentamos el emprendimiento universitario impulsando iniciativas innovadoras. Nuestra incubadora respalda activamente <strong style="color: var(--uaa-navy); font-size: 30px;">${incTot}</strong> proyectos de negocios, de los cuales <strong style="color: var(--uaa-gold-vibrant); font-size: 30px;">${incStart}</strong> han logrado consolidarse exitosamente como <em>startups</em> en el mercado actual.`);

    // 3. Párrafos de la Feria Ambiental
    const pFeria = `Durante ${datos['FECHA'] || ''} se llevó a cabo la ${datos['EDICION'] || ''} ${datos['NOMBRE'] || ''}, ${datos['CUERPO'] || ''}`;
    document.getElementById('b16-feria-p1').innerText = pFeria;
    document.getElementById('b16-feria-res').innerText = datos['RESULTADOS'] || '';
    
    const feriaConcl = document.getElementById('b16-feria-concl');
    if (datos['CONCLUSION']) {
        feriaConcl.innerText = datos['CONCLUSION'];
        feriaConcl.style.display = 'block';
    }

    // 4. Inyección de Tarjetas con las Imágenes PNG
    let htmlDesglose = '';
    desgloseFeria.forEach(item => {
        const imgTag = item.img ? `<img src="${escapeHTML(item.img)}" alt="${escapeHTML(item.material)}" style="width: 100%; height: 100%; object-fit: contain; opacity: 0.85;">` : '';

        htmlDesglose += `
        <div class="b16-feria-card" style="background: #FFFFFF; border-radius: 16px; padding: 20px 24px; display: flex; align-items: center; gap: 18px; box-shadow: 0 4px 12px rgba(22, 48, 114, 0.05); transition: transform 0.2s, box-shadow 0.2s; cursor: default;">
            <div style="width: 52px; height: 52px; border-radius: 12px; background: rgba(21, 96, 130, 0.05); display: flex; align-items: center; justify-content: center; flex-shrink: 0; padding: 10px;">
            <div style="width: 100%; height: 100%;">
                ${imgTag}
            </div>
            </div>
            <div>
            <div style="font-size: 12px; font-weight: 700; color: var(--text-muted); text-transform: uppercase; letter-spacing: 0.08em; margin-bottom: 4px;">${escapeHTML(item.material)}</div>
            <div style="font-size: 24px; font-weight: 800; color: var(--uaa-navy); line-height: 1;">
                <span class="counter-dec" data-target="${escapeHTML(item.kilos)}">0</span><span style="font-size: 14px; font-weight: 600; color: var(--text-secondary); margin-left: 6px;">kg</span>
            </div>
            </div>
        </div>
        `;
    });
    const feriaDesglose = document.getElementById('b16-feria-desglose');
    setSafeHTML(feriaDesglose, htmlDesglose);

    // Efecto hover (antes con onmouseover/onmouseout en línea, que el saneador elimina)
    if (feriaDesglose) {
        feriaDesglose.querySelectorAll('.b16-feria-card').forEach(card => {
            card.addEventListener('mouseenter', () => {
                card.style.transform = 'translateY(-3px)';
                card.style.boxShadow = '0 12px 24px rgba(22, 48, 114, 0.12)';
            });
            card.addEventListener('mouseleave', () => {
                card.style.transform = 'none';
                card.style.boxShadow = '0 4px 12px rgba(22, 48, 114, 0.05)';
            });
        });
    }

    const animarDatoDecimal = (elemento, objetivo) => {
        const duration = 1400;
        const startTime = performance.now();
        const update = (currentTime) => {
        const progress = Math.min((currentTime - startTime) / duration, 1);
        const easeOut = 1 - Math.pow(1 - progress, 3);
        const actual = easeOut * objetivo;
        elemento.innerText = actual.toLocaleString('es-MX', { minimumFractionDigits: 2, maximumFractionDigits: 2 });
        
        if (progress < 1) {
            requestAnimationFrame(update);
        } else {
            elemento.innerText = objetivo.toLocaleString('es-MX', { minimumFractionDigits: 2, maximumFractionDigits: 2 });
        }
        };
        requestAnimationFrame(update);
    };

    // 5. Detonador de animaciones
    setTimeout(() => {
        const cardsContainer = document.getElementById('bloque-16-cards');
        if(!cardsContainer) return;

        cardsContainer.querySelectorAll('.counter').forEach(c => {
        if(typeof animarDato === 'function') animarDato(c, parseFloat(c.getAttribute('data-target') || 0));
        });
        cardsContainer.querySelectorAll('.counter-dec').forEach(c => {
        animarDatoDecimal(c, parseFloat(c.getAttribute('data-target') || 0));
        });
    }, 50);

})
.catch(error => console.error('Detalle del error en Bloque 16:', error));
});

// =========================================================================
// AUTOMATIZACIÓN BLOQUE: DUDAS / CONTACTO
// =========================================================================
window.addEventListener('DOMContentLoaded', () => {
fetchSheetData('Dudas').then(data => {
    
    // 1. Objeto para almacenar toda la información temporalmente
    let infoContacto = { correo: '', direccion: '', telefono: '', extension: '', edificio: '' };

    // 2. Leer todas las filas de la base de datos
    for (let i = 0; i < data.length; i++) {
        const row = data[i];
        if (!row || row.length === 0) continue;

        const etiqueta = (row[0] || '').trim();
        const valor = (row[1] || '').trim();

        if (etiqueta.includes('Correo')) infoContacto.correo = valor;
        else if (etiqueta.includes('Direcci')) infoContacto.direccion = valor;
        else if (etiqueta.includes('Teléf')) infoContacto.telefono = valor;
        else if (etiqueta.includes('Extensi')) infoContacto.extension = valor;
        else if (etiqueta.includes('Edificio')) infoContacto.edificio = valor;
    }

    // 3. INYECTAR LA INFORMACIÓN AL HTML
    
    // Inyectar el Correo
    if (infoContacto.correo) {
        const linkCorreo = document.getElementById('contacto-correo-link');
        if (linkCorreo) {
        linkCorreo.innerText = infoContacto.correo;
        // Solo se genera el mailto si es una dirección simple (evita inyectar ?bcc=, &body=, etc.)
        if (/^[^\s@<>()"',;:?&=\\]+@[^\s@<>()"',;:?&=\\]+\.[^\s@<>()"',;:?&=\\]+$/.test(infoContacto.correo)) {
            linkCorreo.href = `mailto:${infoContacto.correo}`;
        }
        }
    }

    // Inyectar Dirección
    if (infoContacto.direccion) {
        const elDireccion = document.getElementById('contacto-direccion');
        if (elDireccion) elDireccion.innerText = infoContacto.direccion;
    }

    // Inyectar Teléfono y Extensión (combinados)
    if (infoContacto.telefono || infoContacto.extension) {
        const elTelefono = document.getElementById('contacto-telefono');
        let textoTelefono = infoContacto.telefono;
        // Si hay extensión, la agregamos en un renglón nuevo
        if (infoContacto.extension) {
        textoTelefono += `\n${infoContacto.extension}`;
        }
        if (elTelefono) elTelefono.innerText = textoTelefono;
    }

    // Inyectar Edificio
    if (infoContacto.edificio) {
        const elEdificio = document.getElementById('contacto-edificio');
        if (elEdificio) elEdificio.innerText = infoContacto.edificio;
    }

    })
    .catch(error => {
    console.error('Detalle del error en Bloque Dudas:', error);
    });
});

/* =====================================================
   CHATBOT UAA EN NÚMEROS
   Control de apertura y cierre
   ===================================================== */

const chatbotLauncher = document.getElementById('chatbot-launcher');
const chatbotWindow = document.getElementById('chatbot-window');
const chatbotClose = document.getElementById('chatbot-close');
const chatbotFooterNote = document.querySelector('.chatbot-footer-note');

/** Actualiza la nota inferior del chat (exclusivamente en entorno local) para indicar qué servidor está activo. */
function actualizarNotaServidorLocal(estado) {
    if (!ES_CHATBOT_LOCAL || !chatbotFooterNote) return;
    if (estado === 'local') {
        chatbotFooterNote.textContent = '🟢 Modo pruebas: Conectado a Servidor Local (localhost:3000)';
    } else if (estado === 'render') {
        chatbotFooterNote.textContent = '☁️ Modo pruebas: Conectado a Render (servidor local apagado)';
    }
}

/** Verifica silenciosamente en entorno local si node servidor.js está encendido al abrir la ventana del chat. */
async function verificarEstadoServidorLocal() {
    if (!ES_CHATBOT_LOCAL) return;
    try {
        const res = await fetch('http://localhost:3000/', {
            method: 'GET',
            signal: AbortSignal.timeout(1500),
            credentials: 'omit'
        });
        actualizarNotaServidorLocal(res.ok ? 'local' : 'render');
    } catch (_) {
        actualizarNotaServidorLocal('render');
    }
}

if (chatbotLauncher && chatbotWindow && chatbotClose) {

    // Abrir chatbot con animación
    chatbotLauncher.addEventListener('click', () => {

        chatbotWindow.style.display = 'flex';
        chatbotLauncher.style.display = 'none';

        // Forzar reflow para que la transición CSS se active
        void chatbotWindow.offsetHeight;
        chatbotWindow.classList.add('chatbot-open');

        verificarEstadoServidorLocal();

    });

    // Cerrar chatbot con animación
    chatbotClose.addEventListener('click', () => {

        chatbotWindow.classList.remove('chatbot-open');

        // Esperar a que termine la transición antes de ocultar
        chatbotWindow.addEventListener('transitionend', function handler() {
            chatbotWindow.removeEventListener('transitionend', handler);
            chatbotWindow.style.display = 'none';
            chatbotLauncher.style.display = 'flex';
        });

    });

}

/* =====================================================
   Envío de mensajes
   ===================================================== */

const chatbotInput = document.getElementById('chatbot-input');
const chatbotSend = document.getElementById('chatbot-send');
const chatbotMessages = document.getElementById('chatbot-messages');

// Límites del lado del cliente (el servidor también debe validarlos)
const CHATBOT_MAX_LENGTH = 150;       // caracteres máximos por pregunta
const CHATBOT_MIN_INTERVAL_MS = 1500; // tiempo mínimo entre envíos
const CHATBOT_TIMEOUT_MS = 60000;     // tiempo máximo de espera de la respuesta
const MAX_HISTORIAL = 3;              // cantidad de mensajes previos del usuario que se envían
const historialUsuario = [];          // últimos mensajes del usuario
let chatbotEnviando = false;
let chatbotUltimoEnvio = 0;

if (chatbotInput) {
    chatbotInput.setAttribute('maxlength', String(CHATBOT_MAX_LENGTH));
}

/**
 * Detecta enlaces en texto plano, en este orden de prioridad:
 *   1. Enlaces en formato Markdown: [texto](https://...)
 *   2. URLs entre corchetes:        [https://...]
 *   3. URLs sueltas (http/https, www.)
 *   4. Correos electrónicos
 * La alternativa de URL va antes que la de correo para que un "@" dentro de una URL no se tome como correo.
 */
const CHATBOT_LINK_REGEX = /\[([^\]\n]{0,200})\]\(\s*((?:https?:\/\/|www\.)[^\s<>"']+?)\s*\)|\[\s*((?:https?:\/\/|www\.)[^\s<>"'\[\]]+)\s*\]|\b(?:https?:\/\/|www\.)[^\s<>"'\[\]]+|\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/gi;

const CHATBOT_URL_INICIO_REGEX = /^(?:https?:\/\/|www\.)/i;

/** Indica si una URL apunta a Google Maps (ubicaciones). */
function esEnlaceDeMapa(url) {
    try {
        const u = new URL(url);
        const host = u.hostname.replace(/^www\./i, '').toLowerCase();
        return host === 'maps.app.goo.gl'
            || host.startsWith('maps.google.')
            || (host === 'goo.gl' && u.pathname.startsWith('/maps'))
            || (/^google\.[a-z.]+$/.test(host) && u.pathname.startsWith('/maps'));
    } catch (_) {
        return false;
    }
}

/**
 * Reduce un hostname a su dominio principal para que la etiqueta sea corta
 * (p. ej. consultapublicamx.plataformadetransparencia.org.mx → plataformadetransparencia.org.mx).
 */
function dominioCortoChatbot(hostname) {
    const partes = String(hostname || '').replace(/^www\./i, '').split('.').filter(Boolean);
    if (partes.length <= 2) return partes.join('.');
    // Dominios de segundo nivel por país: org.mx, gob.mx, com.mx, edu.mx, etc.
    const segundoNivel = /^(com|org|gob|gov|edu|net|ac|co)$/i.test(partes[partes.length - 2]);
    return partes.slice(segundoNivel ? -3 : -2).join('.');
}

/**
 * Texto amigable para un enlace: se usa el texto del Markdown si es descriptivo;
 * si no (o si el texto es la propia URL), se genera una etiqueta según el destino.
 */
function etiquetaEnlaceChatbot(url, textoOriginal) {
    const texto = (textoOriginal || '').trim();
    if (texto && !CHATBOT_URL_INICIO_REGEX.test(texto)) return texto;
    if (esEnlaceDeMapa(url)) return 'Ver ubicación en el mapa';
    try {
        return `Abrir en ${dominioCortoChatbot(new URL(url).hostname)}`;
    } catch (_) {
        return 'Abrir enlace';
    }
}

/** Aplica texto, clases y atributos homogéneos a un enlace web del chatbot. */
function decorarEnlaceChatbot(enlace, url, textoOriginal) {
    const etiqueta = document.createElement('span');
    etiqueta.className = 'chatbot-link-text';
    etiqueta.textContent = etiquetaEnlaceChatbot(url, textoOriginal);
    enlace.replaceChildren(etiqueta);
    enlace.classList.add('chatbot-link');
    if (esEnlaceDeMapa(url)) enlace.classList.add('chatbot-link--map');
    // La dirección completa queda visible al pasar el cursor y para lectores de pantalla
    enlace.title = url;
    enlace.setAttribute('aria-label', `${enlace.textContent} (se abre en una pestaña nueva)`);
    enlace.target = '_blank';
    enlace.rel = 'noopener noreferrer';
}

/** Quita la puntuación final que no forma parte del enlace (p. ej. "https://uaa.mx." o "(https://uaa.mx)"). */
function recortarPuntuacionFinal(texto) {
    const pares = { ')': '(', ']': '[', '}': '{' };
    let resultado = texto;
    while (resultado.length) {
        const ultimo = resultado.slice(-1);
        if (/[.,;:!?¡¿'"»”’…]/.test(ultimo)) {
            resultado = resultado.slice(0, -1);
            continue;
        }
        if (pares[ultimo]) {
            // Solo se quita el cierre si no tiene su apertura dentro de la URL (p. ej. enlaces de Wikipedia)
            const aperturas = resultado.split(pares[ultimo]).length - 1;
            const cierres = resultado.split(ultimo).length - 1;
            if (cierres > aperturas) {
                resultado = resultado.slice(0, -1);
                continue;
            }
        }
        break;
    }
    return resultado;
}

/**
 * Convierte en enlaces clicables las URLs y correos escritos como texto plano
 * (incluidos los enlaces en formato Markdown).
 * Trabaja sobre nodos de texto del DOM YA SANEADO (nunca sobre la cadena HTML),
 * por lo que no puede introducir etiquetas ni atributos nuevos. Se omite el texto
 * que ya está dentro de <a>, <code> o <pre>.
 */
function linkificarTexto(raiz) {
    if (!raiz) return;

    // Enlaces <a> que ya venían en la respuesta: si muestran la URL cruda, se les da una etiqueta amigable
    raiz.querySelectorAll('a[href^="http"]').forEach(a => {
        const visible = a.textContent.trim();
        if (!visible || CHATBOT_URL_INICIO_REGEX.test(visible)) {
            decorarEnlaceChatbot(a, a.getAttribute('href'), '');
        }
    });

    const walker = document.createTreeWalker(raiz, NodeFilter.SHOW_TEXT, {
        acceptNode(nodo) {
            return nodo.parentElement && nodo.parentElement.closest('a, code, pre')
                ? NodeFilter.FILTER_REJECT
                : NodeFilter.FILTER_ACCEPT;
        }
    });

    const nodos = [];
    while (walker.nextNode()) nodos.push(walker.currentNode);

    for (const nodo of nodos) {
        const texto = nodo.nodeValue;
        const coincidencias = Array.from(texto.matchAll(CHATBOT_LINK_REGEX));
        if (!coincidencias.length) continue;

        const fragmento = document.createDocumentFragment();
        let cursor = 0;

        for (const coincidencia of coincidencias) {
            const inicio = coincidencia.index;
            if (inicio < cursor) continue;

            // [texto](url) y [url] consumen toda la coincidencia (corchetes y paréntesis incluidos)
            const esMarkdown = coincidencia[2] !== undefined;
            const esCorchetes = coincidencia[3] !== undefined;
            let enlaceTexto;
            let longitud;
            let textoVisible = '';
            if (esMarkdown) {
                enlaceTexto = coincidencia[2];
                textoVisible = coincidencia[1];
                longitud = coincidencia[0].length;
            } else if (esCorchetes) {
                enlaceTexto = recortarPuntuacionFinal(coincidencia[3]);
                longitud = coincidencia[0].length;
            } else {
                enlaceTexto = recortarPuntuacionFinal(coincidencia[0]);
                longitud = enlaceTexto.length;
            }
            if (!enlaceTexto) continue;

            const esCorreo = !CHATBOT_URL_INICIO_REGEX.test(enlaceTexto);
            const destino = esCorreo
                ? `mailto:${enlaceTexto}`
                : (/^www\./i.test(enlaceTexto) ? `https://${enlaceTexto}` : enlaceTexto);
            const href = safeUrl(destino);
            if (!href || href === '#') continue;

            if (inicio > cursor) {
                fragmento.appendChild(document.createTextNode(texto.slice(cursor, inicio)));
            }

            const enlace = document.createElement('a');
            enlace.href = href;
            if (esCorreo) {
                // Los correos se muestran completos
                enlace.textContent = enlaceTexto;
            } else {
                // Las URLs se muestran con una etiqueta descriptiva (p. ej. "Ver ubicación en el mapa")
                decorarEnlaceChatbot(enlace, destino, textoVisible);
            }
            fragmento.appendChild(enlace);

            cursor = inicio + longitud;
        }

        if (cursor === 0) continue; // ninguna coincidencia válida
        if (cursor < texto.length) {
            fragmento.appendChild(document.createTextNode(texto.slice(cursor)));
        }
        nodo.replaceWith(fragmento);
    }
}

/** Crea una burbuja de mensaje. Si `esHTML` es true el contenido se sanea; si no, se inserta como texto. */
function crearMensajeChatbot(clase, contenido, esHTML = false) {
    const mensaje = document.createElement('div');
    mensaje.className = `chatbot-message ${clase}`;
    const burbuja = document.createElement('div');
    burbuja.className = 'message-bubble';
    if (esHTML) {
        setSafeHTML(burbuja, contenido);
        linkificarTexto(burbuja); // después de sanear: solo se crean <a> con URLs validadas por safeUrl()
    } else {
        burbuja.textContent = contenido;
    }
    mensaje.appendChild(burbuja);
    return mensaje;
}

/** Muestra botones de preguntas sugeridas relacionadas debajo de la respuesta del bot. */
function renderizarSugerenciasChatbot(listaSugerencias) {
    if (!chatbotMessages || !Array.isArray(listaSugerencias) || listaSugerencias.length === 0) return;

    const previo = document.getElementById('chatbot-suggestions');
    if (previo) previo.remove();

    const contenedor = document.createElement('div');
    contenedor.id = 'chatbot-suggestions';
    contenedor.className = 'chatbot-suggestions';
    contenedor.setAttribute('role', 'group');
    contenedor.setAttribute('aria-label', 'Preguntas sugeridas');

    listaSugerencias.slice(0, 3).forEach((texto) => {
        if (typeof texto !== 'string' || !texto.trim()) return;
        const preguntaSugerida = texto.trim();
        const boton = document.createElement('button');
        boton.type = 'button';
        boton.className = 'chatbot-suggestion';
        boton.textContent = preguntaSugerida;
        boton.addEventListener('click', () => {
            enviarMensajeChatbot(preguntaSugerida);
        });
        contenedor.appendChild(boton);
    });

    if (contenedor.childElementCount > 0) {
        chatbotMessages.appendChild(contenedor);
    }
}

async function enviarMensajeChatbot(textoPredefinido) {

    if (!chatbotInput || !chatbotMessages) return;

    // Evitar envíos simultáneos o demasiado seguidos
    const ahora = Date.now();
    if (chatbotEnviando || ahora - chatbotUltimoEnvio < CHATBOT_MIN_INTERVAL_MS) {
        return;
    }

    const origen = typeof textoPredefinido === 'string' ? textoPredefinido : chatbotInput.value;
    const pregunta = origen.trim().slice(0, CHATBOT_MAX_LENGTH);

    // No enviar mensajes vacíos
    if (!pregunta) {
        return;
    }

    // Al enviar el primer mensaje, se ocultan las preguntas sugeridas
    const sugerencias = document.getElementById('chatbot-suggestions');
    if (sugerencias) sugerencias.remove();

    chatbotEnviando = true;
    chatbotUltimoEnvio = ahora;
    if (chatbotSend) chatbotSend.disabled = true;

    // Mostrar pregunta del usuario (como texto plano, nunca como HTML)
    const mensajeUsuario = crearMensajeChatbot('user-message', pregunta);

    chatbotMessages.appendChild(mensajeUsuario);

    // Limpiar caja de texto
    chatbotInput.value = '';

    // Bloquear el campo de texto mientras se espera la respuesta (se recuerda si tenía el foco)
    const inputTeniaFoco = document.activeElement === chatbotInput;
    chatbotInput.disabled = true;

    // Mostrar indicador de carga
    const chatbotLoading = document.getElementById('chatbot-loading');

    if (chatbotLoading) {
        chatbotLoading.style.display = 'flex';
    }

    // Desplazar conversación hacia abajo
    chatbotMessages.scrollTop = chatbotMessages.scrollHeight;

    // Historial: últimos mensajes previos del usuario (sin incluir la pregunta actual)
    const historial = historialUsuario.slice(-MAX_HISTORIAL);
    historialUsuario.push(pregunta);
    if (historialUsuario.length > MAX_HISTORIAL) historialUsuario.shift();

    const controlador = new AbortController();
    const temporizador = setTimeout(() => controlador.abort(), CHATBOT_TIMEOUT_MS);

    try {

        const opcionesFetch = {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json'
            },
            body: JSON.stringify({
                pregunta: pregunta,
                historial: historial
            }),
            signal: controlador.signal,
            credentials: 'omit'
        };

        let response;
        if (ES_CHATBOT_LOCAL) {
            try {
                response = await fetch(CHATBOT_API_URL_LOCAL, opcionesFetch);
                actualizarNotaServidorLocal('local');
                console.info('🟢 Chatbot conectado a servidor LOCAL (' + CHATBOT_API_URL_LOCAL + ')');
            } catch (errorLocal) {
                if (controlador.signal.aborted) throw errorLocal;
                actualizarNotaServidorLocal('render');
                console.warn('☁️ Servidor local no disponible; usando Render como respaldo...');
                response = await fetch(CHATBOT_API_URL_PROD, opcionesFetch);
            }
        } else {
            response = await fetch(CHATBOT_API_URL_PROD, opcionesFetch);
        }

        // Si el servidor no devuelve JSON válido, se trata como error
        let resultado = {};
        try {
            resultado = await response.json();
        } catch (_) {
            throw new Error('Respuesta no válida del servidor.');
        }

        if (!response.ok) {
            throw new Error(
                (resultado && resultado.error) || 'Error al comunicarse con el servidor.'
            );
        }

        // Crear mensaje del bot (la respuesta se sanea: se conserva el formato pero se elimina cualquier script)
        const respuesta = (resultado && typeof resultado.respuesta === 'string' && resultado.respuesta.trim())
            ? resultado.respuesta
            : 'No se recibió una respuesta.';

        const mensajeBot = crearMensajeChatbot('bot-message', respuesta, true);

        chatbotMessages.appendChild(mensajeBot);

        // Mostrar nuevas sugerencias relacionadas con la consulta actual
        if (resultado && Array.isArray(resultado.sugerencias) && resultado.sugerencias.length > 0) {
            renderizarSugerenciasChatbot(resultado.sugerencias);
        }

    } catch (error) {

        console.error('❌ Error del chatbot:', error && error.message ? error.message : error);

        const mensajeError = crearMensajeChatbot(
            'bot-message',
            'Lo siento, ocurrió un problema al consultar la información. Por favor, intenta nuevamente.'
        );

        chatbotMessages.appendChild(mensajeError);

    } finally {

        clearTimeout(temporizador);
        chatbotEnviando = false;
        if (chatbotSend) chatbotSend.disabled = false;
        chatbotInput.disabled = false;
        if (inputTeniaFoco) chatbotInput.focus();

        // Ocultar indicador de carga
        if (chatbotLoading) {
            chatbotLoading.style.display = 'none';
        }

        // Llevar conversación al final
        chatbotMessages.scrollTop = chatbotMessages.scrollHeight;

    }
}


/* Botón enviar */

if (chatbotSend) {

    chatbotSend.addEventListener('click', () => {

        enviarMensajeChatbot();

    });

}


/* Preguntas sugeridas */

document.querySelectorAll('.chatbot-suggestion').forEach((boton) => {

    boton.addEventListener('click', () => {

        enviarMensajeChatbot(boton.textContent);

    });

});


/* Tecla Enter */

if (chatbotInput) {

    chatbotInput.addEventListener('keydown', (event) => {

        if (event.key === 'Enter') {

            event.preventDefault();

            enviarMensajeChatbot();

        }

    });

}
