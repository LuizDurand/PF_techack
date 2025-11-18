import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.preprocessing import StandardScaler
import joblib
import os

class PhishingModel:
    def __init__(self):
        self.model_path = "src/ml_model/phishing_model.joblib"
        self.scaler_path = "src/ml_model/scaler.joblib"
        self.model = None
        self.scaler = None
        self._load_or_train_model()
    
    def _load_or_train_model(self):
        """Carrega modelo existente ou treina um novo"""
        if os.path.exists(self.model_path) and os.path.exists(self.scaler_path):
            self.model = joblib.load(self.model_path)
            self.scaler = joblib.load(self.scaler_path)
        else:
            self._train_new_model()
    
    def _train_new_model(self):
        """Treina um novo modelo com dados sintéticos"""
        # Gera dados sintéticos para treinamento
        n_samples = 1000
        np.random.seed(42)
        
        # Features sintéticas
        X = np.random.rand(n_samples, 8)  # 8 features
        
        # Gera labels baseados em regras
        y = np.zeros(n_samples)
        
        # Simula URLs maliciosas
        for i in range(n_samples):
            # Alto número de subdomínios
            if X[i, 0] > 0.8:  
                y[i] = 1
            # Domínio muito novo
            if X[i, 1] < 0.2:  
                y[i] = 1
            # Muitos caracteres especiais
            if X[i, 2] > 0.7:  
                y[i] = 1
            # SSL inválido
            if X[i, 3] < 0.3:  
                y[i] = 1
            # Formulários suspeitos
            if X[i, 4] > 0.9:  
                y[i] = 1
            # Muitos redirecionamentos
            if X[i, 5] > 0.8:  
                y[i] = 1
            # Em lista negra
            if X[i, 6] > 0.95: 
                y[i] = 1
            # Screenshots suspeitos
            if X[i, 7] > 0.85:
                y[i] = 1
        
        # Prepara o modelo
        self.scaler = StandardScaler()
        X_scaled = self.scaler.fit_transform(X)
        
        self.model = RandomForestClassifier(
            n_estimators=100,
            max_depth=10,
            random_state=42
        )
        
        # Treina o modelo
        self.model.fit(X_scaled, y)
        
        # Salva o modelo
        os.makedirs(os.path.dirname(self.model_path), exist_ok=True)
        joblib.dump(self.model, self.model_path)
        joblib.dump(self.scaler, self.scaler_path)
    
    def predict_proba(self, features):
        """Retorna a probabilidade de uma URL ser maliciosa"""
        features_array = np.array([
            features.get('n_subdomains', 0) / 5,  # Normaliza número de subdomínios
            features.get('domain_age', 365) / 365,  # Normaliza idade do domínio
            features.get('sus_chars', 0) / 10,  # Normaliza caracteres suspeitos
            features.get('ssl_valid', 1),  # SSL válido (1) ou inválido (0)
            features.get('has_forms', 0),  # Presença de formulários suspeitos
            features.get('n_redirects', 0) / 5,  # Normaliza número de redirecionamentos
            features.get('blacklisted', 0),  # Em lista negra
            features.get('screenshot_score', 0)  # Score da análise visual
        ]).reshape(1, -1)
        
        # Escala as features
        features_scaled = self.scaler.transform(features_array)
        
        # Retorna probabilidade de ser malicioso
        return self.model.predict_proba(features_scaled)[0][1]

# Instância global do modelo
model = PhishingModel()