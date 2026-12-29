.pragma library

function pad(value) {
    return value < 10 ? "0" + value : String(value);
}

// "HH:MM:SS"; the hours are not capped.
function duration(seconds) {
    const total = Math.max(0, Math.floor(seconds));
    return pad(Math.floor(total / 3600)) + ":" + pad(Math.floor(total / 60) % 60) + ":" + pad(total % 60);
}

// "M:SS" for a countdown.
function countdown(seconds) {
    const total = Math.max(0, Math.ceil(seconds));
    return Math.floor(total / 60) + ":" + pad(total % 60);
}

function dataSize(bytes) {
    return Qt.locale().formattedDataSize(bytes);
}

function speed(bytesPerSecond) {
    return dataSize(bytesPerSecond) + "/s";
}

// Proton's levels: low is 0..75, medium 76..90, high 91..100.
function loadLevel(percent) {
    if (percent <= 75)
        return "low";
    return percent <= 90 ? "medium" : "high";
}
