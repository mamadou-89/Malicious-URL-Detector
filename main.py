import os
import base64
import httpx
import asyncio
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, HttpUrl
from dotenv import load_dotenv

# Chargement des variables d'environnement depuis le fichier .env
load_dotenv()

VIRUSTOTAL_API_KEY = os.getenv("VIRUSTOTAL_API_KEY")
ALIENVAULT_API_KEY = os.getenv("ALIENVAULT_API_KEY")

app = FastAPI(
    title="Malicious URL Detector API",
    description="API d'analyse d'URLs via VirusTotal et AlienVault OTX",
    version="1.0.0"
)

class URLRequest(BaseModel):
    url: HttpUrl

class AnalysisResponse(BaseModel):
    url: str
    virustotal: dict
    alienvault: dict

async def check_virustotal(url: str, client: httpx.AsyncClient) -> dict:
    
    if not VIRUSTOTAL_API_KEY or VIRUSTOTAL_API_KEY == "votre_cle_virustotal_ici":
        return {"error": "Clé API VirusTotal manquante ou invalide"}
    
    # L'API v3 de VirusTotal attend l'URL encodée en base64url (sans le padding final "=")
    url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
    headers = {"x-apikey": VIRUSTOTAL_API_KEY}
    api_url = f"https://www.virustotal.com/api/v3/urls/{url_id}"

    try:
        response = await client.get(api_url, headers=headers)
        if response.status_code == 200:
            data = response.json()
            stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
            return stats # Retourne les compteurs (malicious, suspicious, harmless, etc.)
        elif response.status_code == 404:
            return {"message": "URL non trouvée dans la base VirusTotal (jamais scannée)"}
        else:
            return {"error": f"Erreur HTTP {response.status_code}"}
    except Exception as e:
        return {"error": str(e)}

async def check_alienvault(url: str, client: httpx.AsyncClient) -> dict:
    if not ALIENVAULT_API_KEY or ALIENVAULT_API_KEY == "votre_cle_alienvault_ici":
        return {"error": "Clé API AlienVault manquante ou invalide"}

    headers = {"X-OTX-API-KEY": ALIENVAULT_API_KEY}
    api_url = f"https://otx.alienvault.com/api/v1/indicators/url/{url}/general"

    try:
        response = await client.get(api_url, headers=headers)
        if response.status_code == 200:
            data = response.json()
            pulse_info = data.get("pulse_info", {})
            # On limite à 5 "pulses" pour ne pas surcharger la réponse JSON
            return {
                "pulse_count": pulse_info.get("count", 0),
                "recent_pulses": [pulse.get("name") for pulse in pulse_info.get("pulses", [])][:5] 
            }
        elif response.status_code in (400, 404):
            return {"message": "Aucun renseignement trouvé dans AlienVault OTX"}
        else:
            return {"error": f"Erreur HTTP {response.status_code}"}
    except Exception as e:
        return {"error": str(e)}

@app.post("/analyze", response_model=AnalysisResponse)
async def analyze_url(request: URLRequest):
    target_url = str(request.url)
    
    # Utilisation d'un client asynchrone pour interroger les deux API en même temps
    async with httpx.AsyncClient(timeout=10.0) as client:
        vt_task = check_virustotal(target_url, client)
        otx_task = check_alienvault(target_url, client)
        
        # asyncio.gather permet d'attendre les deux résultats en parallèle
        vt_result, otx_result = await asyncio.gather(vt_task, otx_task)

    return AnalysisResponse(
        url=target_url,
        virustotal=vt_result,
        alienvault=otx_result
    )