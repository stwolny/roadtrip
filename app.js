'use strict';

const $ = id => document.getElementById(id);
const localSeedCreation = ['localhost', '127.0.0.1', '[::1]'].includes(location.hostname);
$('create').hidden = !localSeedCreation;
const enc = new TextEncoder();
const dec = new TextDecoder();
const ITER = 600000;
let vault = null;
let data = null;
let password = null;
let dirty = false;
let activeDayIndex = 0;
let activeView = 'trip';

const b64 = bytes => btoa(String.fromCharCode(...bytes));
const un64 = value => Uint8Array.from(atob(value), character => character.charCodeAt(0));
const isRecord = value => value !== null && typeof value === 'object' && !Array.isArray(value);

async function derive(passphrase, salt) {
    const raw = await crypto.subtle.importKey('raw', enc.encode(passphrase), 'PBKDF2', false, ['deriveKey']);
    return crypto.subtle.deriveKey(
        { name: 'PBKDF2', salt, iterations: ITER, hash: 'SHA-256' },
        raw,
        { name: 'AES-GCM', length: 256 },
        false,
        ['encrypt', 'decrypt']
    );
}

async function encrypt(value, passphrase) {
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const key = await derive(passphrase, salt);
    const ciphertext = new Uint8Array(await crypto.subtle.encrypt(
        { name: 'AES-GCM', iv },
        key,
        enc.encode(JSON.stringify(value))
    ));
    return {
        version: 1,
        kdf: 'PBKDF2-SHA256',
        iterations: ITER,
        cipher: 'AES-256-GCM',
        salt: b64(salt),
        iv: b64(iv),
        ciphertext: b64(ciphertext)
    };
}

async function decrypt(value, passphrase) {
    if (!isRecord(value) || value.version !== 1 || value.iterations !== ITER ||
        value.kdf !== 'PBKDF2-SHA256' || value.cipher !== 'AES-256-GCM') {
        throw Error('Unsupported or invalid vault');
    }
    const salt = un64(value.salt);
    const iv = un64(value.iv);
    if (salt.length !== 16 || iv.length !== 12) throw Error('Invalid vault');
    return JSON.parse(dec.decode(await crypto.subtle.decrypt(
        { name: 'AES-GCM', iv },
        await derive(passphrase, salt),
        un64(value.ciphertext)
    )));
}

function validateTrip(value) {
    if (!isRecord(value)) throw Error('Trip data must be a JSON object.');
    const collections = ['itinerary', 'bookings', 'attractions', 'events', 'unresolved', 'sources'];
    for (const key of collections) {
        if (!Array.isArray(value[key])) throw Error(`Trip data must contain an "${key}" array.`);
    }
    if (!value.itinerary.every(day => isRecord(day) &&
        (day.route === undefined || Array.isArray(day.route)) &&
        (day.stops === undefined || Array.isArray(day.stops)))) {
        throw Error('Each itinerary entry must be an object with route and stops arrays.');
    }
    for (const key of ['bookings', 'attractions', 'events']) {
        if (!value[key].every(isRecord)) throw Error(`Each "${key}" entry must be an object.`);
    }
    if (!value.unresolved.every(item => typeof item === 'string') ||
        !value.sources.every(item => typeof item === 'string')) {
        throw Error('"unresolved" and "sources" must contain text entries.');
    }
    return value;
}

function download(value) {
    const url = URL.createObjectURL(new Blob([JSON.stringify(value, null, 2)], { type: 'application/json' }));
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = 'vault.json';
    anchor.click();
    setTimeout(() => URL.revokeObjectURL(url), 10000);
}

function changed() {
    dirty = true;
    $('saveStatus').textContent = 'Unsaved changes. Encrypt and download before closing.';
}

function displayValue(value) {
    if (value === null || value === undefined || value === '') return '—';
    if (Array.isArray(value)) return value.map(displayValue).join(', ');
    if (isRecord(value)) return JSON.stringify(value);
    return String(value);
}

function displayDate(value) {
    if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}/.test(value)) return value || '';
    const [year, month, day] = value.slice(0, 10).split('-').map(Number);
    return new Intl.DateTimeFormat(undefined, { day: 'numeric', month: 'long', year: 'numeric' })
        .format(new Date(year, month - 1, day));
}

const cardFields = {
    booking: [
        ['status', 'Status'],
        ['checkIn', 'Check-in'],
        ['checkOut', 'Check-out'],
        ['checkInWindow', 'Check-in time'],
        ['checkOutBy', 'Check-out by'],
        ['arrivalTime', 'Arrival'],
        ['address', 'Address'],
        ['phone', 'Phone'],
        ['room', 'Room'],
        ['guests', 'Guests'],
        ['breakfast', 'Breakfast']
    ],
    attraction: [
        ['city', 'City'],
        ['date', 'Date'],
        ['time', 'Time'],
        ['address', 'Address'],
        ['gps', 'GPS'],
        ['hours', 'Hours'],
        ['winterHours', 'Winter hours'],
        ['status', 'Status']
    ],
    event: [
        ['date', 'Date'],
        ['start', 'From'],
        ['end', 'Until'],
        ['place', 'Location'],
        ['address', 'Address']
    ]
};

function cardValue(key, value) {
    if (key === 'breakfast' && typeof value === 'boolean') return value ? 'Included' : 'Not included';
    if (['date', 'checkIn', 'checkOut'].includes(key)) return displayDate(value);
    if (['start', 'end'].includes(key) && typeof value === 'string' && value.includes('T')) {
        return `${displayDate(value)}, ${value.slice(11, 16)}`;
    }
    return displayValue(value);
}

function renderCards(container, entries, type) {
    container.replaceChildren();
    if (!entries.length) {
        const empty = document.createElement('p');
        empty.className = 'empty-state';
        empty.textContent = 'Nothing planned for this day.';
        container.append(empty);
        return;
    }
    for (const entry of entries) {
        const article = document.createElement('article');
        article.className = 'day-card';
        const heading = document.createElement('h3');
        heading.textContent = displayValue(entry.name) === '—' ? 'Details' : displayValue(entry.name);
        article.append(heading);
        const facts = document.createElement('dl');
        facts.className = 'card-facts';
        for (const [key, label] of cardFields[type]) {
            if (entry[key] === null || entry[key] === undefined || entry[key] === '') continue;
            const term = document.createElement('dt');
            const description = document.createElement('dd');
            term.textContent = label;
            if (key === 'phone') {
                const link = document.createElement('a');
                link.href = `tel:${String(entry[key]).replace(/[^\d+]/g, '')}`;
                link.textContent = String(entry[key]);
                description.append(link);
            } else {
                description.textContent = cardValue(key, entry[key]);
            }
            facts.append(term, description);
        }
        article.append(facts);
        container.append(article);
    }
}

function dateMatchesBooking(booking, date) {
    return Boolean(booking.checkIn && date >= booking.checkIn &&
        (!booking.checkOut || date < booking.checkOut));
}

function attractionMatchesDay(attraction, day) {
    if (attraction.date) return attraction.date === day.date;
    const normalize = value => value.normalize('NFD').replace(/[\u0300-\u036f]/g, '').toLocaleLowerCase();
    const name = typeof attraction.name === 'string' ? normalize(attraction.name) : '';
    const matchingStopDay = data.itinerary.find(candidate => Array.isArray(candidate.stops) &&
        candidate.stops.some(stop => isRecord(stop) && typeof stop.name === 'string' &&
            name && normalize(stop.name).includes(name)));
    if (matchingStopDay) return matchingStopDay.date === day.date;
    if (!attraction.city) return false;
    const city = normalize(attraction.city);
    const firstRouteDay = data.itinerary.find(candidate => Array.isArray(candidate.route) &&
        candidate.route.some(place => typeof place === 'string' && normalize(place).includes(city)));
    return firstRouteDay?.date === day.date;
}

function renderDay(index) {
    activeDayIndex = index >= 0 && index < data.itinerary.length ? index : 0;
    const day = data.itinerary[activeDayIndex];
    const tabs = [...$('dayPicker').querySelectorAll('[role="tab"]')];
    tabs.forEach((tab, tabIndex) => {
        const selected = tabIndex === activeDayIndex;
        tab.setAttribute('aria-selected', String(selected));
        tab.tabIndex = selected ? 0 : -1;
    });
    if (tabs[activeDayIndex]) tabs[activeDayIndex].scrollIntoView({ block: 'nearest', inline: 'center' });

    const hasMultipleDays = data.itinerary.length > 1;
    $('dayNavigation').hidden = !hasMultipleDays;
    $('previousDay').hidden = !day || activeDayIndex === 0;
    $('nextDay').hidden = !day || activeDayIndex === data.itinerary.length - 1;
    $('previousDay').disabled = !day || activeDayIndex === 0;
    $('nextDay').disabled = !day || activeDayIndex === data.itinerary.length - 1;
    $('dayPosition').hidden = !day || !hasMultipleDays;
    $('dayPosition').textContent = day ? `Day ${activeDayIndex + 1} of ${data.itinerary.length}` : 'No days';

    if (!day) {
        $('dayDate').textContent = '';
        $('dayRoute').textContent = 'No itinerary days';
        $('daySummary').replaceChildren();
        $('dayStops').replaceChildren();
        const empty = document.createElement('li');
        empty.className = 'empty-state';
        empty.textContent = 'No itinerary days have been added.';
        $('dayStops').append(empty);
        renderCards($('dayBookings'), [], 'booking');
        renderCards($('dayAttractions'), [], 'attraction');
        renderCards($('dayEvents'), [], 'event');
        return;
    }

    $('dayPanel').setAttribute('aria-labelledby', tabs[activeDayIndex].id);
    $('dayDate').textContent = displayDate(day.date) || `Day ${activeDayIndex + 1}`;
    $('dayRoute').textContent = Array.isArray(day.route) && day.route.length
        ? day.route.join(' → ')
        : 'Route not specified';

    const summary = $('daySummary');
    summary.replaceChildren();
    for (const [label, value] of [
        ['Driving distance', day.drivingKm === null || day.drivingKm === undefined ? 'Not entered' : `${displayValue(day.drivingKm)} km`],
        ['Driving time', day.drivingTime || day.drivingDuration || 'Not entered'],
        ['Overnight stay', day.overnight || 'Not entered']
    ]) {
        const item = document.createElement('div');
        item.className = 'travel-stat';
        const strong = document.createElement('span');
        strong.className = 'travel-label';
        strong.textContent = label;
        const detail = document.createElement('span');
        detail.className = 'travel-value';
        detail.textContent = value;
        item.append(strong, detail);
        summary.append(item);
    }
    if (day.drivingNotes) {
        const notes = document.createElement('p');
        notes.className = 'travel-notes';
        notes.textContent = day.drivingNotes;
        summary.append(notes);
    }

    const stops = $('dayStops');
    stops.replaceChildren();
    if (!Array.isArray(day.stops) || !day.stops.length) {
        const empty = document.createElement('li');
        empty.className = 'empty-state';
        empty.textContent = 'No stops listed for this day.';
        stops.append(empty);
    } else {
        for (const stop of day.stops) {
            const item = document.createElement('li');
            if (isRecord(stop)) {
                const heading = document.createElement('strong');
                heading.textContent = stop.name || 'Stop';
                item.append(heading);
                const detail = [stop.time, stop.kind, stop.details].filter(Boolean).join(' · ');
                if (detail) {
                    const paragraph = document.createElement('p');
                    paragraph.textContent = detail;
                    item.append(paragraph);
                }
            } else {
                item.textContent = displayValue(stop);
            }
            stops.append(item);
        }
    }

    renderCards($('dayBookings'), data.bookings.filter(booking => dateMatchesBooking(booking, day.date)), 'booking');
    renderCards($('dayAttractions'), data.attractions.filter(attraction => attractionMatchesDay(attraction, day)), 'attraction');
    renderCards($('dayEvents'), data.events.filter(event => event.date === day.date), 'event');
}

function renderDayPicker() {
    const picker = $('dayPicker');
    picker.replaceChildren();
    picker.hidden = data.itinerary.length < 2;
    data.itinerary.forEach((day, index) => {
        const tab = document.createElement('button');
        tab.type = 'button';
        tab.id = `dayTab-${index}`;
        tab.className = 'day-tab';
        tab.setAttribute('role', 'tab');
        tab.setAttribute('aria-controls', 'dayPanel');
        tab.setAttribute('aria-label', `Day ${index + 1}, ${displayDate(day.date) || 'date not set'}`);
        const dayNumber = document.createElement('span');
        dayNumber.className = 'day-tab-index';
        dayNumber.textContent = `DAY ${index + 1}`;
        const date = document.createElement('span');
        date.className = 'day-tab-date';
        date.textContent = displayDate(day.date) || 'Date not set';
        tab.append(dayNumber, date);
        tab.addEventListener('click', () => renderDay(index));
        tab.addEventListener('keydown', event => {
            let nextIndex = index;
            if (event.key === 'ArrowRight') nextIndex = Math.min(index + 1, data.itinerary.length - 1);
            else if (event.key === 'ArrowLeft') nextIndex = Math.max(index - 1, 0);
            else if (event.key === 'Home') nextIndex = 0;
            else if (event.key === 'End') nextIndex = data.itinerary.length - 1;
            else return;
            event.preventDefault();
            renderDay(nextIndex);
            picker.querySelector(`#dayTab-${nextIndex}`).focus();
        });
        picker.append(tab);
    });
    renderDay(activeDayIndex);
}

function setView(view) {
    activeView = view;
    $('gate').hidden = true;
    $('content').hidden = view !== 'trip';
    $('editorView').hidden = view !== 'editor';
    $('openEditor').hidden = view !== 'trip';
    $('backToTrip').hidden = view !== 'editor';
    $('lock').hidden = false;
}

function render() {
    validateTrip(data);
    $('tripTitle').textContent = data.title || 'Daily itinerary';
    $('tripPeriod').textContent = [displayDate(data.start), displayDate(data.flightDeparture || data.end)]
        .filter(Boolean).join(' – ');
    renderDayPicker();
    $('tripData').value = JSON.stringify(data, null, 2);
    setView(activeView);
}

function lock() {
    if (dirty && !confirm('Discard unsaved edits?')) return;
    data = null;
    password = null;
    dirty = false;
    activeView = 'trip';
    $('content').hidden = true;
    $('editorView').hidden = true;
    $('gate').hidden = false;
    $('openEditor').hidden = true;
    $('backToTrip').hidden = true;
    $('lock').hidden = true;
    $('pass').value = '';
    $('dayPicker').replaceChildren();
    $('dayStops').replaceChildren();
    $('dayBookings').replaceChildren();
    $('dayAttractions').replaceChildren();
    $('dayEvents').replaceChildren();
    $('daySummary').replaceChildren();
    $('tripData').value = '';
    $('saveStatus').textContent = '';
    activeDayIndex = 0;
    $('status').textContent = 'Locked. Enter your password.';
}

function returnToTrip() {
    if (dirty && !confirm('Discard unsaved edits?')) return;
    if (dirty) {
        dirty = false;
        $('tripData').value = JSON.stringify(data, null, 2);
        $('saveStatus').textContent = '';
    }
    setView('trip');
    $('dayPanel').focus({ preventScroll: true });
}

$('create').addEventListener('click', async () => {
    const passphrase = $('pass').value;
    if (passphrase.length < 16) {
        $('status').textContent = 'Choose a unique password of at least 16 characters.';
        return;
    }
    if (vault && !confirm('Replace the loaded vault with a new itinerary?')) return;
    try {
        const { tripSeed } = await import('./seed.js');
        const initialData = validateTrip(structuredClone(tripSeed));
        const encryptedVault = await encrypt(initialData, passphrase);
        download(encryptedVault);
        data = initialData;
        password = passphrase;
        vault = encryptedVault;
        dirty = false;
        activeView = 'trip';
        render();
        $('saveStatus').textContent = 'Initial encrypted vault downloaded. Keep the plaintext seed local and use the encrypted vault for publishing.';
    } catch (error) {
        $('status').textContent = `Creation failed: ${error.message}`;
    }
});

$('unlock').addEventListener('click', async () => {
    if (!vault) {
        $('status').textContent = 'No vault loaded. Create one locally or import an encrypted vault.';
        return;
    }
    try {
        const passphrase = $('pass').value;
        const trip = validateTrip(await decrypt(vault, passphrase));
        data = trip;
        password = passphrase;
        dirty = false;
        activeView = 'trip';
        render();
    } catch (error) {
        $('status').textContent = `Unable to unlock this vault: ${error.message}`;
    }
});

$('import').addEventListener('click', () => $('file').click());
$('file').addEventListener('change', async event => {
    try {
        const file = event.target.files[0];
        if (file) {
            vault = JSON.parse(await file.text());
            $('status').textContent = 'Encrypted vault imported. Unlock with your password.';
        }
    } catch (error) {
        $('status').textContent = `Invalid vault file: ${error.message}`;
    }
    event.target.value = '';
});

$('save').addEventListener('click', async () => {
    try {
        const updatedData = validateTrip(JSON.parse($('tripData').value));
        const encryptedVault = await encrypt(updatedData, password);
        download(encryptedVault);
        data = updatedData;
        vault = encryptedVault;
        dirty = false;
        render();
        $('saveStatus').textContent = 'Encrypted vault.json downloaded. Replace the repository copy; never publish the plaintext seed.';
    } catch (error) {
        $('saveStatus').textContent = `Save failed: ${error.message}`;
    }
});

$('tripData').addEventListener('input', changed);
$('lock').addEventListener('click', lock);
$('openEditor').addEventListener('click', () => {
    setView('editor');
    $('tripData').focus();
});
$('backToTrip').addEventListener('click', returnToTrip);
$('previousDay').addEventListener('click', () => renderDay(Math.max(activeDayIndex - 1, 0)));
$('nextDay').addEventListener('click', () => renderDay(Math.min(activeDayIndex + 1, data.itinerary.length - 1)));
let swipeOrigin = null;
$('dayPanel').addEventListener('pointerdown', event => {
    if (event.pointerType !== 'touch' || event.target.closest('a, button, input, textarea')) return;
    swipeOrigin = { x: event.clientX, y: event.clientY };
});
$('dayPanel').addEventListener('pointerup', event => {
    if (!swipeOrigin) return;
    const deltaX = event.clientX - swipeOrigin.x;
    const deltaY = event.clientY - swipeOrigin.y;
    swipeOrigin = null;
    if (Math.abs(deltaX) < 56 || Math.abs(deltaX) < Math.abs(deltaY)) return;
    renderDay(Math.max(0, Math.min(
        activeDayIndex + (deltaX < 0 ? 1 : -1),
        data.itinerary.length - 1
    )));
});
$('dayPanel').addEventListener('pointercancel', () => {
    swipeOrigin = null;
});
window.addEventListener('beforeunload', event => {
    if (dirty) {
        event.preventDefault();
        event.returnValue = '';
    }
});
window.addEventListener('pagehide', () => {
    data = null;
    password = null;
});

(async () => {
    try {
        const response = await fetch('./vault.json', { cache: 'no-store' });
        if (response.ok) {
            vault = await response.json();
            $('status').textContent = 'Encrypted vault found. Enter password.';
        } else {
            $('status').textContent = 'No vault yet. Create one locally or import an encrypted vault.';
        }
    } catch {
        $('status').textContent = 'Offline or vault unavailable. Import an encrypted vault.';
    }
})();

if ('serviceWorker' in navigator) navigator.serviceWorker.register('./sw.js').catch(() => {});
