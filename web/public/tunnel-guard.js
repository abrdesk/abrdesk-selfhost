// A desktop connection whose WebSocket is slow to open (tests: web/test/tunnel-guard.test.js;
// GlitchTip ABRDESK-6, 2026-11-15). guacamole-common-js marks the tunnel "unstable" 1.5 s
// after connect() even while the socket is still opening, and counts an unstable tunnel as
// connected. So Guacamole.Client's own 5 s 'nop' (and any key or mouse sent meanwhile) calls
// WebSocket.send() on a socket that is not open yet, and the browser throws InvalidStateError.
// The library means to drop messages until the tunnel is up; this makes it do so.
function guardTunnelSend(tunnel) {
    const send = tunnel.sendMessage;
    tunnel.sendMessage = function () {
        try {
            return send.apply(this, arguments);
        } catch (e) {
            // Only "not open yet": every other failure still shows up
            if (e && e.name === 'InvalidStateError') return;
            throw e;
        }
    };
    return tunnel;
}

if (typeof module !== 'undefined') module.exports = { guardTunnelSend };
