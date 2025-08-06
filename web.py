import streamlit as st
from utils import register_user, authenticate_user, detect_threats
from scanner import scan_network

import os
import json
import base64
from PIL import Image

# --- Session state handling ---
if "auth" not in st.session_state:
    st.session_state.auth = False
if "page" not in st.session_state:
    st.session_state.page = "login"
if "logged_in" not in st.session_state:
    st.session_state.logged_in = False


# --- Page Config ---
st.set_page_config(page_title="CyberScanX", layout="wide", page_icon="🔒")

# --- Load Images ---
logo_path = "static/logo.jpg"
banner_path = "static/banner.jpg"
background_path = "static/login_bg.jpg"

def get_base64_image(image_path):
    with open(image_path, "rb") as img_file:
        return base64.b64encode(img_file.read()).decode()

logo_base64 = get_base64_image(logo_path)
bg_base64 = get_base64_image(background_path)

# --- Custom CSS Styling ---
st.markdown(f"""
    <style>
        .main {{
            background-image: url('data:image/jpg;base64,{bg_base64}');
            background-size: cover;
            background-position: center;
            padding: 0;
            margin: 0;
        }}
        .stApp {{
            background-color: rgba(0, 0, 0.80, 0.75);
            color: white;
        }}
        .title-container {{
            display: flex;
            justify-content: center;
            align-items: center;
            margin-bottom: 2rem;
        }}
        .title-container img {{
            height: 60px;
            margin-right: 15px;
            border-radius: 10px;
        }}
        h1, h2, h3 {{
            color: #a61124;
        }}
        .stButton>button {{
            background-color: #a61124 !important;
            color: white !important;
            font-weight: bold;
            padding: 0.5em 2em;
            border-radius: 8px;
        }}
        .signup-text {{
            color: #ffffff;
            font-size: 0.9em;
        }}
        .signup-text a {{
            color: #f34242;
            text-decoration: underline;
            font-weight: bold;
            cursor: pointer;
        }}
    </style> 
""", unsafe_allow_html=True)

# --- Login Page ---
def login_page():
    st.markdown("<div class='title-container'><img src='data:image/jpg;base64," + logo_base64 + "'><h1>🔐 Login to Network Scanner</h1></div>", unsafe_allow_html=True)
    username = st.text_input("Username")
    password = st.text_input("Password", type="password")

    if st.button("Login"):
        if authenticate_user(username, password):
            st.session_state.auth = True
            st.session_state.page = "dashboard"
            st.experimental_rerun() if hasattr(st, 'experimental_rerun') else st.rerun()
        else:
            st.error("Invalid credentials!")

    st.markdown("<p class='signup-text'>Don't have an account? <a href='#' onclick=\"window.location.reload()\">Sign up here</a></p>", unsafe_allow_html=True)

# --- Sign Up Page ---
def signup_page():
    st.title("📝 Register New User")
    username = st.text_input("New Username")
    password = st.text_input("New Password", type="password")

    if st.button("Register"):
        if register_user(username, password):
            st.success("Registration successful. Please log in.")
            st.session_state.page = "login"
            st.experimental_rerun() if hasattr(st, 'experimental_rerun') else st.rerun()
        else:
            st.warning("User already exists!")

    if st.button("Back to Login"):
        st.session_state.page = "login"
        st.experimental_rerun() if hasattr(st, 'experimental_rerun') else st.rerun()

# --- Dashboard Page ---
def dashboard_page():
    st.markdown(f"""
        <div style='background-image: url("data:image/jpg;base64,{bg_base64}");
                    background-size: cover;
                    background-position: center;
                    padding: 2rem;
                    border-radius: 12px;
                    margin-bottom: 2rem;
                    box-shadow: 0 0 12px rgba(0,0,0,0.6);'>
            <h2 style='color: #fff;'>Welcome to CyberScanX</h2>
        </div>
    """, unsafe_allow_html=True)

    st.title("📡 Real-Time Network Scanner")

    if st.button("🔍 Scan Connected Network"):
        with st.spinner("Scanning network..."):
            devices = scan_network()
            results = detect_threats(devices)

        st.success("Scan Complete ✅")
        for device in results:
            with st.expander(f"🖥️ {device['IP']} ({device['Host']})"):
                st.write(f"**MAC Address**: {device['MAC']}")
                st.write(f"**Packet Length**: {device['packet_length']}")
                st.write(f"**Src Port**: {device['src_port']} | **Dst Port**: {device['dst_port']}")
                st.write(f"**Threat Detected**: {device['Threat']}")
                st.write(f"**Threat Type**: {device['Threat_Type']}")

    if st.button("🚪 Logout"):
        st.session_state.auth = False
        st.session_state.page = "login"
        st.experimental_rerun() if hasattr(st, 'experimental_rerun') else st.rerun()

# --- Page Router ---
def run_app():
    # Only update session_state.page if the user clicks in the sidebar
    page = st.sidebar.selectbox("Navigation", ["Login", "Signup", "Dashboard"])

    if page == "Login" and st.session_state.page != "dashboard":
        st.session_state.page = "login"
    elif page == "Signup":
        st.session_state.page = "signup"
    elif page == "Dashboard":
        if st.session_state.auth:
            st.session_state.page = "dashboard"
        else:
            st.warning("Please login to access the dashboard")
            st.session_state.page = "login"

    # Now route properly
    if st.session_state.page == "login":
        login_page()
    elif st.session_state.page == "signup":
        signup_page()
    elif st.session_state.auth and st.session_state.page == "dashboard":
        dashboard_page()
    else:
        st.session_state.page = "login"
        login_page()

# --- Run the App ---
run_app()