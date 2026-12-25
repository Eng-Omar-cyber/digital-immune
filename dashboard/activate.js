"use strict";
(() => {
    const form = document.getElementById("activation-form");
    const passwordInput =
        document.getElementById("new-password");
    const confirmInput =
        document.getElementById("confirm-password");
    const button =
        document.getElementById("activate-button");
    const message =
        document.getElementById("activation-message");
    let activationToken = null;
    let submitting = false;

    // Display Message
    function showMessage(text, type = "") {
        message.textContent = text;
        message.className = type;
        message.hidden = !text;
    }

    // Read and Remove Token from URL
    const params = new URLSearchParams(
        window.location.hash.slice(1)
    );
    const tokens = params.getAll("token");
    try {
        history.replaceState(
            null,
            "",
            window.location.pathname
        );
    } catch {
        showMessage(
            "Unable to securely open the activation page.",
            "critical"
        );
        return;
    }
    if (
        tokens.length !== 1 ||
        !/^[A-Za-z0-9_-]{43}$/.test(tokens[0])
    ) {
        showMessage(
            "Invalid or missing activation link. Please request a new invitation.",
            "critical"
        );
        return;
    }
    activationToken = tokens[0];
    form.hidden = false;

    // Account Activation
    form.addEventListener("submit", async event => {
        event.preventDefault();
        if (!activationToken || submitting) {
            return;
        }
        const password = passwordInput.value;
        const confirmation = confirmInput.value;
        if (password.length < 12 || password.length > 128) {
            showMessage(
                "Password must contain 12–128 characters.",
                "critical"
            );
            return;
        }
        if (password !== confirmation) {
            showMessage(
                "Passwords do not match.",
                "critical"
            );
            return;
        }
        submitting = true;
        button.disabled = true;
        button.textContent = "Activating...";
        showMessage("");
        try {
            const response = await fetch("/auth/activate", {
                method: "POST",
                headers: {
                    "Content-Type": "application/json"
                },
                cache: "no-store",
                body: JSON.stringify({
                    token: activationToken,
                    password: password
                })
            });
            const data = await response.json().catch(() => null);
            if (response.ok && data?.status === "Active") {
                activationToken = null;
                form.reset();
                form.hidden = true;
                showMessage(
                    "Account activated successfully. Redirecting to login...",
                    "normal"
                );
                setTimeout(() => {
                    window.location.replace("/dashboard/");
                }, 1500);
                return;
            }
            if (response.status === 400) {
                activationToken = null;
                form.reset();
                form.hidden = true;
                showMessage(
                    "This activation link is invalid, expired or already used.",
                    "critical"
                );
                return;
            }
            if (response.status === 422) {
                showMessage(
                    "Invalid activation data. Check your password.",
                    "critical"
                );
                return;
            }
            showMessage(
                "Activation could not be confirmed. Try signing in or contact your administrator.",
                "critical"
            );
        } catch {
            showMessage(
                "Unable to connect to the server. Activation could not be confirmed.",
                "critical"
            );
        } finally {
            passwordInput.value = "";
            confirmInput.value = "";
            submitting = false;
            button.disabled = false;
            button.textContent = "Activate Account";
        }
    });
})();
