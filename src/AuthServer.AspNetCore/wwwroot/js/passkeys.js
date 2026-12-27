// Passkeys (ADR-0026): asks the browser for one, and posts its answer in the page's own form. No request of its own.
//
// A form is one of ours when it has data-passkey: "sign-in" (its button only), "autofill" (the email field offers passkeys too) or
// "add". It holds what to ask (data-passkey-options, WebAuthn's JSON), a hidden PasskeyAnswer field for the answer, and the page's
// texts for a failure ([data-passkey-failed], hidden). It's hidden until this script finds that the browser can do it, and
// [data-passkey-unsupported] shows until then.
(() => {
    "use strict";

    const supported = typeof window.PublicKeyCredential?.parseRequestOptionsFromJSON === "function"
        && typeof window.PublicKeyCredential.parseCreationOptionsFromJSON === "function";
    const form = document.querySelector("form[data-passkey]");
    if (!supported || !form)
        return;

    const adding = form.dataset.passkey === "add";
    const answer = form.elements.namedItem("PasskeyAnswer");
    const button = form.querySelector("button[type=submit]");

    // The request that waits in the email field's autofill. A browser has one request at a time: the button's ends this one.
    let waiting = null;

    function base64Url(buffer) {
        let binary = "";
        for (const byte of new Uint8Array(buffer))
            binary += String.fromCharCode(byte);
        return btoa(binary).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
    }

    // Written out rather than JSON.stringify(credential): some password managers replace the browser's object with one that has no
    // working toJSON.
    function serialize(credential) {
        const response = credential.response;
        const json = { clientDataJSON: base64Url(response.clientDataJSON) };
        if (adding) {
            json.attestationObject = base64Url(response.attestationObject);
            json.transports = response.getTransports?.() ?? [];
        } else {
            json.authenticatorData = base64Url(response.authenticatorData);
            json.signature = base64Url(response.signature);
            if (response.userHandle)
                json.userHandle = base64Url(response.userHandle);
        }

        return JSON.stringify({
            id: base64Url(credential.rawId),
            type: credential.type,
            clientExtensionResults: {},
            response: json,
        });
    }

    async function ask(options) {
        const json = JSON.parse(form.dataset.passkeyOptions);
        const credential = adding
            ? await navigator.credentials.create({ ...options, publicKey: PublicKeyCredential.parseCreationOptionsFromJSON(json) })
            : await navigator.credentials.get({ ...options, publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(json) });
        if (!credential)
            throw new Error("The browser gave no passkey.");

        answer.value = serialize(credential);
        const remember = form.elements.namedItem("RememberMe");
        if (remember)
            remember.value = document.querySelector("[data-passkey-remember]")?.checked ? "true" : "false";
        form.submit();
    }

    // Shows the text for this error's name when the page has one ("InvalidStateError": there's a passkey for this account already), or
    // the general one: browsers don't say more, on purpose. Without a name, shows none.
    function showFailure(name) {
        const texts = [...form.querySelectorAll("[data-passkey-failed]")];
        const text = name && (texts.find(element => element.dataset.passkeyFailed === name)
            ?? texts.find(element => !element.dataset.passkeyFailed));
        for (const element of texts)
            element.hidden = element !== text;
    }

    async function offerInAutofill() {
        if (!await PublicKeyCredential.isConditionalMediationAvailable?.() || button.disabled)
            return;

        waiting = new AbortController();
        // Nobody asked for this one: when it fails, or the button ends it, there's nothing to say.
        await ask({ mediation: "conditional", signal: waiting.signal }).catch(() => { });
    }

    form.addEventListener("submit", async event => {
        event.preventDefault();
        button.disabled = true;
        showFailure(null);
        waiting?.abort();
        waiting = null;
        try {
            await ask({});
        } catch (error) {
            showFailure(error?.name ?? "Error");
        } finally {
            button.disabled = false;
        }
    });

    form.hidden = false;
    for (const element of document.querySelectorAll("[data-passkey-unsupported]"))
        element.hidden = true;
    if (form.dataset.passkey === "autofill")
        offerInAutofill();
})();
