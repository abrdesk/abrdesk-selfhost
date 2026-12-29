// Where the desktop picture goes on one axis of the page (index.html applyView; tests in
// web/test/view-fit.test.js). start/room: the part of the page the user can see; on a
// phone the keyboard covers the bottom, so the room is smaller than the page. pan: the
// wanted position of the picture's edge; moved: the user moved or zoomed it.
// A picture that fits is centered in the visible part until the user moves it, and then
// stays fully visible. A larger one (zoomed) never leaves an empty gap at an edge.
function placeAxis(size, start, room, pan, moved) {
    const a = start, b = start + room - size;
    if (!moved && size <= room) return (a + b) / 2;
    return Math.min(Math.max(a, b), Math.max(Math.min(a, b), pan));
}

if (typeof module !== 'undefined') module.exports = { placeAxis };
