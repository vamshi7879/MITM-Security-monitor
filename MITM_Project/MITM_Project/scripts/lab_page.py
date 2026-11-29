def render_page(secure=False):
    if secure:
        status_class = "secure"
        status_title = "HTTPS CONNECTION"
        status_message = (
            "This page is being served over HTTPS. "
            "TLS is enabled for this connection."
        )
    else:
        status_class = "warning"
        status_title = "HTTP SECURITY WARNING"
        status_message = (
            "This page is using unencrypted HTTP. "
            "Information sent over this connection is not protected by TLS."
        )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">

    <title>SecureLab Network Security</title>

    <style>
        * {{
            box-sizing: border-box;
        }}

        body {{
            margin: 0;
            min-height: 100vh;
            background: #0b1120;
            color: #e5e7eb;
            font-family: Arial, sans-serif;
            display: flex;
            justify-content: center;
            align-items: center;
            padding: 25px;
        }}

        .container {{
            width: 100%;
            max-width: 520px;
            background: #111827;
            border: 1px solid #263449;
            border-radius: 15px;
            padding: 30px;
            box-shadow: 0 15px 40px rgba(0, 0, 0, 0.3);
        }}

        h1 {{
            margin-top: 0;
            color: #ffffff;
        }}

        .status {{
            padding: 16px;
            border-radius: 9px;
            margin: 22px 0;
            line-height: 1.5;
        }}

        .warning {{
            background: #451a1a;
            border: 1px solid #ef4444;
            color: #fecaca;
        }}

        .secure {{
            background: #123524;
            border: 1px solid #22c55e;
            color: #bbf7d0;
        }}

        input {{
            display: block;
            width: 100%;
            padding: 13px;
            margin: 12px 0;
            background: #0b1120;
            border: 1px solid #374151;
            border-radius: 7px;
            color: white;
        }}

        button {{
            width: 100%;
            padding: 13px;
            border: 0;
            border-radius: 7px;
            background: #2563eb;
            color: white;
            font-weight: bold;
            cursor: pointer;
        }}

        button:hover {{
            background: #1d4ed8;
        }}

        .note {{
            margin-top: 20px;
            color: #9ca3af;
            font-size: 13px;
            line-height: 1.5;
        }}
    </style>
</head>

<body>
    <main class="container">

        <h1>SecureLab</h1>

        <p>Educational Network Security Demonstration</p>

        <div class="status {status_class}">
            <strong>{status_title}</strong>
            <p>{status_message}</p>
        </div>

        <h3>Test Form</h3>

        <form method="POST" action="/login">

            <input
                type="text"
                name="username"
                placeholder="Demo username"
                autocomplete="off"
                required
            >

            <input
                type="password"
                name="password"
                placeholder="Demo password"
                autocomplete="off"
                required
            >

            <button type="submit">Submit Lab Test</button>

        </form>

        <p class="note">
            Use only dummy test data. This educational server does not
            store or display submitted form contents.
        </p>

    </main>

    <script>
        const isSecure = window.location.protocol === "https:";

        if (!isSecure) {{
            window.addEventListener("submit", function(event) {{
                const confirmed = window.confirm(
                    "Security warning: this form is being submitted over " +
                    "unencrypted HTTP. Continue with this dummy lab test?"
                );

                if (!confirmed) {{
                    event.preventDefault();
                }}
            }});
        }}
    </script>
</body>
</html>
"""
