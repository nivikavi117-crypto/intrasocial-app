"""Mobile-friendly, emoji-free, professional CSS styling for Streamlit."""

CUSTOM_CSS = """
<style>
:root {
    --is-bg: #f8fafc;
    --is-surface: #ffffff;
    --is-border: #e2e8f0;
    --is-input-border: #cbd5e1;
    --is-text: #111827;
    --is-muted: #475569;
    --is-accent: #1d4ed8;
    --is-accent-soft: #eff6ff;
    --is-badge-bg: #f1f5f9;
}

.stApp {
    background-color: var(--is-bg);
    color: var(--is-text);
}

.stApp h1,
.stApp h2,
.stApp h3,
.stApp h4,
.stApp p,
.stApp label,
.stApp div[data-testid="stMarkdownContainer"] p,
.stApp div[data-testid="stMarkdownContainer"] li,
.stApp div[data-testid="stCaptionContainer"] p {
    color: var(--is-text);
}

/* Form and widget labels: force dark readable text on light mode */
div[data-testid="stWidgetLabel"] label,
div[data-testid="stWidgetLabel"] p,
div[data-testid="stWidgetLabel"] span,
.stTextInput label,
.stTextArea label,
.stSelectbox label,
.stCheckbox label,
.stCheckbox label p,
.stRadio label,
.stRadio label p,
.stRadio div[role="radiogroup"] label p {
    color: #111827 !important;
    font-weight: 500;
}

/* Input boxes, textareas, and selectboxes */
div[data-baseweb="input"] > div,
div[data-baseweb="textarea"] > div,
div[data-baseweb="select"] > div {
    background-color: #ffffff !important;
    color: #111827 !important;
    border-color: var(--is-input-border) !important;
}

div[data-baseweb="input"] input,
div[data-baseweb="textarea"] textarea,
div[data-baseweb="select"] span,
div[data-baseweb="select"] div {
    color: #111827 !important;
    -webkit-text-fill-color: #111827 !important;
}

div[data-baseweb="input"] input::placeholder,
div[data-baseweb="textarea"] textarea::placeholder {
    color: #64748b !important;
    opacity: 1 !important;
    -webkit-text-fill-color: #64748b !important;
}

div[data-baseweb="popover"] ul,
div[data-baseweb="popover"] li,
ul[data-testid="stSelectboxVirtualDropdown"] {
    background-color: #ffffff !important;
    color: #111827 !important;
}

/* Tabs, expanders, and form containers */
button[data-baseweb="tab"],
button[data-baseweb="tab"] p {
    color: #111827 !important;
}

div[data-testid="stExpander"],
div[data-testid="stExpander"] details,
div[data-testid="stExpander"] summary {
    background-color: #ffffff !important;
    color: #111827 !important;
    border-color: var(--is-border) !important;
}

div[data-testid="stExpander"] summary p,
div[data-testid="stExpander"] summary svg {
    color: #111827 !important;
    fill: #111827 !important;
}

div[data-testid="stForm"] {
    background-color: #ffffff;
    border: 1px solid var(--is-border);
    border-radius: 10px;
}

div[data-testid="stAlert"] p {
    color: #111827 !important;
}

.block-container {
    padding-top: 1.25rem;
    padding-bottom: 2.5rem;
    max-width: 780px;
}

#MainMenu, footer, .stDeployButton {
    display: none !important;
}

.is-topbar {
    background: var(--is-surface);
    border: 1px solid var(--is-border);
    border-radius: 10px;
    padding: 0.9rem 1.1rem;
    margin-bottom: 0.75rem;
}

.is-brand {
    font-size: 1.2rem;
    font-weight: 700;
    letter-spacing: -0.02em;
    color: var(--is-text);
    margin: 0;
}

.is-subtitle {
    font-size: 0.85rem;
    color: var(--is-muted);
    margin: 0.15rem 0 0 0;
}

.is-card {
    background: var(--is-surface);
    border: 1px solid var(--is-border);
    border-radius: 10px;
    padding: 1rem 1.1rem;
    margin-bottom: 0.75rem;
    word-wrap: break-word;
    overflow-wrap: anywhere;
}

.is-card-header {
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: baseline;
    gap: 0.4rem;
    margin-bottom: 0.45rem;
}

.is-author {
    font-weight: 600;
    color: var(--is-text);
    font-size: 0.96rem;
}

.is-meta {
    color: var(--is-muted);
    font-size: 0.8rem;
}

.is-badge {
    display: inline-block;
    background: var(--is-badge-bg);
    color: var(--is-text);
    border: 1px solid var(--is-border);
    border-radius: 5px;
    padding: 0.1rem 0.45rem;
    font-size: 0.72rem;
    font-weight: 600;
    letter-spacing: 0.02em;
    text-transform: uppercase;
}

.is-badge-accent {
    background: var(--is-accent-soft);
    color: var(--is-accent);
    border-color: #bfdbfe;
}

.is-post-body {
    color: var(--is-text);
    font-size: 0.95rem;
    line-height: 1.55;
    white-space: pre-wrap;
    margin: 0.35rem 0 0.25rem 0;
}

.is-e2ee-banner {
    background: var(--is-accent-soft);
    border: 1px solid #bfdbfe;
    color: #1e3a8a;
    border-radius: 8px;
    padding: 0.65rem 0.85rem;
    font-size: 0.82rem;
    margin-bottom: 0.75rem;
    word-break: break-all;
}

.is-msg-row {
    border: 1px solid var(--is-border);
    border-radius: 8px;
    padding: 0.7rem 0.9rem;
    margin-bottom: 0.5rem;
    background: var(--is-surface);
}

.is-msg-mine {
    background: #f1f5f9;
    border-color: #cbd5e1;
}

.is-comment {
    border-left: 2px solid var(--is-border);
    padding: 0.35rem 0 0.35rem 0.75rem;
    margin-bottom: 0.45rem;
    font-size: 0.88rem;
}

.stButton > button,
.stFormSubmitButton > button {
    min-height: 44px;
    border-radius: 8px;
    font-weight: 500;
}

.stButton > button {
    background-color: #ffffff !important;
    color: #111827 !important;
    border: 1px solid var(--is-input-border) !important;
}

.stButton > button p {
    color: #111827 !important;
}

.stButton > button:hover {
    background-color: #f1f5f9 !important;
    border-color: #94a3b8 !important;
}

.stFormSubmitButton > button {
    background-color: #1d4ed8 !important;
    color: #ffffff !important;
    border: 1px solid #1d4ed8 !important;
}

.stFormSubmitButton > button p {
    color: #ffffff !important;
}

.stFormSubmitButton > button:hover {
    background-color: #1e40af !important;
    border-color: #1e40af !important;
}

div[data-testid="stRadio"] > div {
    flex-wrap: wrap;
    gap: 0.35rem;
}

@media (max-width: 640px) {
    .block-container {
        padding-left: 0.75rem;
        padding-right: 0.75rem;
        padding-top: 0.75rem;
    }
    .is-card, .is-topbar {
        padding: 0.8rem 0.85rem;
    }
}
</style>
"""
