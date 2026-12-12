/* Passkey (WebAuthn) helpers – login and registration. */
(function ($) {
    'use strict';

    function b64urlToBuffer(value) {
        var base64 = value.replace(/-/g, '+').replace(/_/g, '/');
        var padded = base64 + '==='.slice((base64.length + 3) % 4);
        var binary = atob(padded);
        var bytes = new Uint8Array(binary.length);

        for (var i = 0; i < binary.length; i++) {
            bytes[i] = binary.charCodeAt(i);
        }

        return bytes.buffer;
    }

    function bufferToB64url(buffer) {
        var bytes = new Uint8Array(buffer);
        var binary = '';

        for (var i = 0; i < bytes.length; i++) {
            binary += String.fromCharCode(bytes[i]);
        }

        return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    }

    function api(payload) {
        return $.ajax({
            url: WgPortal.url('api/webauthn.php'),
            method: 'POST',
            contentType: 'application/json',
            dataType: 'json',
            headers: { 'X-CSRF-Token': WgPortal.csrf() },
            data: JSON.stringify(payload)
        });
    }

    function supported() {
        return window.PublicKeyCredential !== undefined && navigator.credentials !== undefined;
    }

    function showError($box, message) {
        $box.text(message).removeClass('hidden');
    }

    function login($button) {
        var $error = $('#passkey-error');

        $error.addClass('hidden');

        if (!supported()) {
            showError($error, $button.data('unsupported'));
            return;
        }

        api({ action: 'login_options' })
            .then(function (options) {
                options.challenge = b64urlToBuffer(options.challenge);

                return navigator.credentials.get({ publicKey: options });
            })
            .then(function (credential) {
                return api({
                    action: 'login_verify',
                    credential: {
                        id: credential.id,
                        clientDataJSON: bufferToB64url(credential.response.clientDataJSON),
                        authenticatorData: bufferToB64url(credential.response.authenticatorData),
                        signature: bufferToB64url(credential.response.signature)
                    }
                });
            })
            .then(function (result) {
                window.location.href = result.redirect;
            })
            .catch(function (err) {
                var message = (err && err.responseJSON && err.responseJSON.error) || $button.data('error');

                showError($error, message);
            });
    }

    function register($button) {
        var $error = $('#passkey-register-error');
        var name = $.trim($('#passkey-name').val() || '');

        $error.addClass('hidden');

        if (!supported()) {
            showError($error, $button.data('unsupported'));
            return;
        }

        api({ action: 'register_options' })
            .then(function (options) {
                options.challenge = b64urlToBuffer(options.challenge);
                options.user.id = b64urlToBuffer(options.user.id);
                options.excludeCredentials = (options.excludeCredentials || []).map(function (item) {
                    return { type: item.type, id: b64urlToBuffer(item.id) };
                });

                return navigator.credentials.create({ publicKey: options });
            })
            .then(function (credential) {
                return api({
                    action: 'register_verify',
                    name: name,
                    credential: {
                        id: credential.id,
                        clientDataJSON: bufferToB64url(credential.response.clientDataJSON),
                        attestationObject: bufferToB64url(credential.response.attestationObject)
                    }
                });
            })
            .then(function () {
                window.location.reload();
            })
            .catch(function (err) {
                var message = (err && err.responseJSON && err.responseJSON.error) || $button.data('error');

                showError($error, message);
            });
    }

    $(function () {
        $('#passkey-login').on('click', function () {
            login($(this));
        });

        $('#passkey-register').on('click', function () {
            register($(this));
        });
    });
}(jQuery));
