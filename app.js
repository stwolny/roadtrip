'use strict';

const $ = id => document.getElementById(id);
const localSeedCreation = ['localhost', '127.0.0.1', '[::1]'].includes(location.hostname);
$('create').hidden = !localSeedCreation;
const enc = new TextEncoder();
const dec = new TextDecoder();
const ITER = 600000;
const LOCAL_STATE_KEY = 'road-trip-vault-state';
let vault = null;
let vaultFingerprint = null;
let pendingVault = null;
let pendingVaultFingerprint = null;
let data = null;
let originalData = null;
let localModified = false;
let localVaultRevision = 1;
let localExportFingerprint = null;
let localExportData = null;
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

async function encrypt(value, passphrase, revision) {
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
        revision,
        updatedAt: new Date().toISOString(),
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
        value.kdf !== 'PBKDF2-SHA256' || value.cipher !== 'AES-256-GCM' ||
        (value.revision !== undefined && (!Number.isSafeInteger(value.revision) || value.revision < 1))) {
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

function getVaultRevision(value) {
    return Number.isSafeInteger(value?.revision) && value.revision > 0 ? value.revision : 1;
}

async function fingerprintVault(value) {
    const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', enc.encode(JSON.stringify(value))));
    return [...digest].map(byte => byte.toString(16).padStart(2, '0')).join('');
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

function readLocalState() {
    const stored = localStorage.getItem(LOCAL_STATE_KEY);
    if (!stored) return null;
    const state = JSON.parse(stored);
    if (!isRecord(state) || state.cacheVersion !== 1 || !isRecord(state.vault) ||
        typeof state.vaultFingerprint !== 'string' || typeof state.modified !== 'boolean') {
        throw Error('Saved itinerary has an unsupported local format.');
    }
    validateTrip(state.originalData);
    validateTrip(state.data);
    if (state.localExportData !== null) validateTrip(state.localExportData);
    return state;
}

function persistLocalState() {
    if (!vault || !vaultFingerprint || !originalData || !data) {
        throw Error('There is no decrypted itinerary to save locally.');
    }
    localStorage.setItem(LOCAL_STATE_KEY, JSON.stringify({
        cacheVersion: 1,
        vault,
        vaultFingerprint,
        originalData,
        data,
        modified: localModified,
        localVaultRevision,
        localExportFingerprint,
        localExportData
    }));
    $('cacheNotice').textContent = localModified
        ? 'Local changes are saved. Decrypted trip details are stored unencrypted in this browser profile.'
        : 'Decrypted trip details are stored unencrypted in this browser profile.';
    $('cacheNotice').hidden = false;
    $('resetLocal').hidden = !localModified;
}

function restoreLocalState(state) {
    vault = state.vault;
    vaultFingerprint = state.vaultFingerprint;
    originalData = validateTrip(state.originalData);
    data = validateTrip(state.data);
    localModified = state.modified;
    localVaultRevision = Math.max(getVaultRevision(vault), Number.isSafeInteger(state.localVaultRevision)
        ? state.localVaultRevision
        : getVaultRevision(vault));
    localExportFingerprint = typeof state.localExportFingerprint === 'string'
        ? state.localExportFingerprint
        : null;
    localExportData = state.localExportData ? validateTrip(state.localExportData) : null;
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
    $('saveStatus').textContent = 'Unsaved editor changes. Save them on this device before leaving.';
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

function headerDate(value) {
    if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}/.test(value)) return '';
    const [year, month, day] = value.slice(0, 10).split('-').map(Number);
    const monthName = new Intl.DateTimeFormat('en', { month: 'long' })
        .format(new Date(year, month - 1, day));
    return `${day} ${monthName} ${year}`;
}

function shortDate(value) {
    if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}/.test(value)) return '';
    const [year, month, day] = value.slice(0, 10).split('-').map(Number);
    return new Intl.DateTimeFormat(undefined, { weekday: 'short', month: 'short', day: 'numeric' })
        .format(new Date(day, month - 1, year));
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
    picker.hidden = data.itinerary.length === 0;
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
        date.textContent = shortDate(day.date) || 'Date not set';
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
    $('exportPasswordField').hidden = view !== 'editor' || Boolean(password);
    $('resetLocal').hidden = view !== 'editor' || !localModified;
}

function render() {
    validateTrip(data);
    const period = [headerDate(data.start), headerDate(data.flightDeparture || data.end)]
        .filter(Boolean).join(' - ');
    $('tripTitle').textContent = period || data.title || 'Daily itinerary';
    renderDayPicker();
    $('tripData').value = JSON.stringify(data, null, 2);
    setView(activeView);
}

function showCacheError(error) {
    $('cacheNotice').textContent = `Could not save decrypted trip data locally: ${error.message}`;
    $('cacheNotice').hidden = false;
}

function showVaultUpdate(value, fingerprint) {
    pendingVault = value;
    pendingVaultFingerprint = fingerprint;
    $('updateMessage').textContent = `Vault revision ${getVaultRevision(value)} is available. Your saved local changes are preserved until you load it.`;
    $('updateNotice').hidden = false;
    $('updatePasswordForm').hidden = true;
    $('updatePassword').value = '';
}

function activateDecryptedVault(nextVault, fingerprint, passphrase, trip) {
    vault = nextVault;
    vaultFingerprint = fingerprint;
    originalData = structuredClone(trip);
    data = structuredClone(trip);
    localModified = false;
    localVaultRevision = getVaultRevision(nextVault);
    localExportFingerprint = null;
    localExportData = null;
    password = passphrase;
    dirty = false;
    activeView = 'trip';
    render();
    try {
        persistLocalState();
    } catch (error) {
        showCacheError(error);
    }
}

async function applyDecryptedVault(nextVault, fingerprint, passphrase) {
    const trip = validateTrip(await decrypt(nextVault, passphrase));
    activateDecryptedVault(nextVault, fingerprint, passphrase, trip);
}

function lock() {
    if (dirty && !confirm('Discard unsaved edits?')) return;
    data = null;
    originalData = null;
    localExportData = null;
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
    $('exportPassword').value = '';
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
        const encryptedVault = await encrypt(initialData, passphrase, 1);
        vault = encryptedVault;
        vaultFingerprint = await fingerprintVault(encryptedVault);
        originalData = structuredClone(initialData);
        download(encryptedVault);
        data = structuredClone(initialData);
        localModified = false;
        localVaultRevision = 1;
        localExportFingerprint = null;
        localExportData = null;
        password = passphrase;
        dirty = false;
        activeView = 'trip';
        render();
        try {
            persistLocalState();
        } catch (error) {
            showCacheError(error);
        }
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
        const fingerprint = vaultFingerprint || await fingerprintVault(vault);
        const savedState = readLocalState();
        if (savedState && savedState.vaultFingerprint === fingerprint) {
            restoreLocalState(savedState);
            password = passphrase;
            dirty = false;
            activeView = 'trip';
            render();
            $('cacheNotice').textContent = localModified
                ? 'Showing locally saved changes. Decrypted trip details are stored unencrypted in this browser profile.'
                : 'Decrypted trip details are stored unencrypted in this browser profile.';
            $('cacheNotice').hidden = false;
        } else {
            if (savedState?.modified &&
                !confirm('This vault differs from the locally saved version. Loading it will replace local changes. Continue?')) return;
            activateDecryptedVault(vault, fingerprint, passphrase, trip);
        }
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
            vaultFingerprint = await fingerprintVault(vault);
            localVaultRevision = getVaultRevision(vault);
            $('status').textContent = 'Encrypted vault imported. Unlock with your password.';
        }
    } catch (error) {
        $('status').textContent = `Invalid vault file: ${error.message}`;
    }
    event.target.value = '';
});

$('saveLocal').addEventListener('click', () => {
    let updatedData;
    try {
        updatedData = validateTrip(JSON.parse($('tripData').value));
    } catch (error) {
        $('saveStatus').textContent = `Local save failed: ${error.message}`;
        return;
    }

    data = updatedData;
    localModified = JSON.stringify(data) !== JSON.stringify(originalData);
    try {
        persistLocalState();
    } catch (error) {
        render();
        $('saveStatus').textContent = `Local save failed: ${error.message}`;
        return;
    }
    dirty = false;
    render();
    $('saveStatus').textContent = localModified
        ? 'Changes saved locally on this device.'
        : 'Local data now matches the original vault.';
});

$('save').addEventListener('click', async () => {
    try {
        const updatedData = validateTrip(JSON.parse($('tripData').value));
        const encryptionPassword = password || $('exportPassword').value;
        if (!encryptionPassword) throw Error('Enter the vault password to encrypt this download.');
        const revision = Math.max(getVaultRevision(vault), localVaultRevision) + 1;
        const encryptedVault = await encrypt(updatedData, encryptionPassword, revision);
        localExportFingerprint = await fingerprintVault(encryptedVault);
        localExportData = structuredClone(updatedData);
        data = updatedData;
        localModified = JSON.stringify(data) !== JSON.stringify(originalData);
        localVaultRevision = revision;
        password = encryptionPassword;
        let localSaveSucceeded = true;
        try {
            persistLocalState();
        } catch (error) {
            localSaveSucceeded = false;
            showCacheError(error);
        }
        download(encryptedVault);
        dirty = !localSaveSucceeded;
        render();
        $('saveStatus').textContent = localSaveSucceeded
            ? `Encrypted vault revision ${revision} downloaded. Replace the repository copy; never publish the plaintext seed.`
            : `Encrypted vault revision ${revision} downloaded, but local storage failed. ${$('cacheNotice').textContent}`;
    } catch (error) {
        $('saveStatus').textContent = `Save failed: ${error.message}`;
    }
});

$('resetLocal').addEventListener('click', () => {
    if (!originalData || !localModified || !confirm('Discard local changes and restore the original vault data?')) return;
    data = structuredClone(originalData);
    localModified = false;
    localVaultRevision = getVaultRevision(vault);
    localExportFingerprint = null;
    localExportData = null;
    dirty = false;
    $('tripData').value = JSON.stringify(data, null, 2);
    let localSaveSucceeded = true;
    try {
        persistLocalState();
    } catch (error) {
        localSaveSucceeded = false;
        showCacheError(error);
    }
    render();
    $('saveStatus').textContent = localSaveSucceeded
        ? 'Local changes were reset to the original vault data.'
        : 'Changes were reset in this session but could not be saved to browser storage.';
});

$('showUpdateForm').addEventListener('click', () => {
    $('updatePasswordForm').hidden = false;
    $('updatePassword').focus();
});

$('applyVaultUpdate').addEventListener('click', async () => {
    if (!pendingVault || !pendingVaultFingerprint) return;
    if ((localModified || dirty) &&
        !confirm('Loading the newer vault will replace locally modified data. Continue?')) return;
    try {
        await applyDecryptedVault(pendingVault, pendingVaultFingerprint, $('updatePassword').value);
        pendingVault = null;
        pendingVaultFingerprint = null;
        $('updateNotice').hidden = true;
        $('updatePassword').value = '';
        $('saveStatus').textContent = `Loaded vault revision ${getVaultRevision(vault)}.`;
    } catch (error) {
        $('updateMessage').textContent = `Unable to load newer vault: ${error.message}`;
    }
});

$('tripData').addEventListener('input', changed);
$('lock').addEventListener('click', lock);
$('openEditor').addEventListener('click', () => {
    setView('editor');
    $('tripData').focus();
});
$('backToTrip').addEventListener('click', returnToTrip);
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
    originalData = null;
    localExportData = null;
    password = null;
});

let checkingVault = false;
async function checkForVaultUpdate() {
    if (checkingVault) return;
    checkingVault = true;
    try {
        const response = await fetch('./vault.json', { cache: 'no-store' });
        if (response.ok) {
            const latestVault = await response.json();
            if (!isRecord(latestVault)) throw Error('Invalid vault file.');
            const latestFingerprint = await fingerprintVault(latestVault);

            if (!vault) {
                vault = latestVault;
                vaultFingerprint = latestFingerprint;
                localVaultRevision = getVaultRevision(latestVault);
                $('status').textContent = 'Encrypted vault found. Enter password.';
            } else if (latestFingerprint === vaultFingerprint) {
                pendingVault = null;
                pendingVaultFingerprint = null;
                $('updateNotice').hidden = true;
            } else if (latestFingerprint === localExportFingerprint && localExportData) {
                vault = latestVault;
                vaultFingerprint = latestFingerprint;
                originalData = structuredClone(localExportData);
                localModified = JSON.stringify(data) !== JSON.stringify(originalData);
                localVaultRevision = getVaultRevision(latestVault);
                localExportFingerprint = null;
                localExportData = null;
                let localSaveSucceeded = true;
                try {
                    persistLocalState();
                } catch (error) {
                    localSaveSucceeded = false;
                    showCacheError(error);
                }
                $('updateNotice').hidden = true;
                if (localSaveSucceeded) {
                    $('cacheNotice').textContent = localModified
                        ? 'Published vault updated. Your newer local changes are preserved. Decrypted data remains unencrypted in this browser profile.'
                        : 'Published vault updated and saved unencrypted on this device.';
                    $('cacheNotice').hidden = false;
                }
            } else if (getVaultRevision(latestVault) >= getVaultRevision(vault)) {
                showVaultUpdate(latestVault, latestFingerprint);
            } else if (data) {
                $('cacheNotice').textContent = `Using local vault revision ${getVaultRevision(vault)}; the published revision ${getVaultRevision(latestVault)} is older.`;
                $('cacheNotice').hidden = false;
            }
        } else if (!data) {
            $('status').textContent = 'No vault yet. Create one locally or import an encrypted vault.';
        }
    } catch (error) {
        if (data) {
            $('cacheNotice').textContent = `Using saved local itinerary; latest vault check failed: ${error.message}`;
            $('cacheNotice').hidden = false;
        } else {
            $('status').textContent = `Offline or vault unavailable: ${error.message}`;
        }
    } finally {
        checkingVault = false;
    }
}

(async () => {
    try {
        const savedState = readLocalState();
        if (savedState) {
            restoreLocalState(savedState);
            activeView = 'trip';
            render();
            $('cacheNotice').textContent = localModified
                ? 'Showing locally saved changes. Decrypted trip details are stored unencrypted in this browser profile.'
                : 'Decrypted trip details are stored unencrypted in this browser profile.';
            $('cacheNotice').hidden = false;
        }
    } catch (error) {
        $('status').textContent = `Saved local itinerary could not be loaded: ${error.message}`;
        $('cacheNotice').textContent = `Saved local itinerary could not be loaded: ${error.message}`;
        $('cacheNotice').hidden = false;
    }

    await checkForVaultUpdate();
})();

document.addEventListener('visibilitychange', () => {
    if (document.visibilityState === 'visible') checkForVaultUpdate();
});
window.addEventListener('online', checkForVaultUpdate);

if ('serviceWorker' in navigator) navigator.serviceWorker.register('./sw.js').catch(() => {});
