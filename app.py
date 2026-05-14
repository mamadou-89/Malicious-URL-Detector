import streamlit as st
import requests
import os

# URL de l'API, par défaut en local, mais surchargeable via Docker
API_URL = os.getenv("API_URL", "http://127.0.0.1:8000")

# Configuration de la page
st.set_page_config(page_title="Malicious URL Detector", page_icon="🛡️", layout="wide")

st.title("🛡️ Détecteur d'URLs Malveillantes (OSINT)")
st.markdown("Analysez la réputation d'une URL via **VirusTotal** et **AlienVault OTX**.")

# Zone de saisie
url_input = st.text_input("Entrez l'URL à analyser :", placeholder="https://exemple.com")

if st.button("Lancer l'analyse 🚀"):
    if url_input:
        with st.spinner("Analyse en cours via l'API FastAPI..."):
            try:
                # On interroge notre propre API FastAPI
                response = requests.post(f"{API_URL}/analyze", json={"url": url_input})
                
                if response.status_code == 200:
                    data = response.json()
                    
                    st.success("Analyse terminée ! Voici les résultats de la Threat Intelligence :")
                    
                    # Création de deux colonnes pour un affichage type "Dashboard"
                    col1, col2 = st.columns(2)
                    
                    with col1:
                        st.subheader("🦠 VirusTotal")
                        vt_data = data.get("virustotal", {})
                        if "error" in vt_data or "message" in vt_data:
                            st.warning(vt_data.get("error") or vt_data.get("message"))
                        else:
                            malicious = vt_data.get("malicious", 0)
                            harmless = vt_data.get("harmless", 0)
                            suspicious = vt_data.get("suspicious", 0)
                            
                            # Mise en valeur de la métrique principale
                            st.metric(label="Détections Malveillantes", value=malicious, delta=f"{suspicious} Suspects", delta_color="inverse")
                            st.write(f"✅ Inoffensif : {harmless} moteurs")

                    with col2:
                        st.subheader("👽 AlienVault OTX")
                        otx_data = data.get("alienvault", {})
                        if "error" in otx_data or "message" in otx_data:
                            st.info(otx_data.get("error") or otx_data.get("message"))
                        else:
                            st.metric(label="Pulses (Campagnes connues)", value=otx_data.get("pulse_count", 0))
                            if otx_data.get("recent_pulses"):
                                st.write("**Noms des campagnes récentes :**")
                                for pulse in otx_data["recent_pulses"]:
                                    st.write(f"- {pulse}")
            except requests.exceptions.ConnectionError:
                st.error("🚨 Impossible de se connecter à l'API. Assurez-vous que le serveur FastAPI tourne sur le port 8000.")
    else:
        st.warning("Veuillez entrer une URL valide.")