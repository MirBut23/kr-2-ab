from fastapi import FastAPI, HTTPException, Response, Request, Depends, Header
from pydantic import BaseModel, EmailStr, Field
from typing import Optional, List
import uuid
import time
import hmac
import hashlib
import datetime

# Инициализация приложения
app = FastAPI(title="Контрольная работа №2", description="Контрольная работа №2")

# ==========================================
# ЗАДАНИЯ 3.1 и 3.2 (Базовые эндпоинты)
# ==========================================

class UserCreate(BaseModel):
    name: str
    email: EmailStr  # Требует pip install email-validator
    age: Optional[int] = Field(None, gt=0)
    is_subscribed: Optional[bool] = False

@app.post("/create_user", tags=["Task 3.1"])
def create_user(user: UserCreate):
    """Задание 3.1: Создание пользователя"""
    return user

# Данные для продуктов (пример из методички)
sample_products = [
    {"product_id": 123, "name": "Smartphone", "category": "Electronics", "price": 599.99},
    {"product_id": 456, "name": "Phone Case", "category": "Accessories", "price": 19.99},
    {"product_id": 789, "name": "Iphone", "category": "Electronics", "price": 1299.99},
    {"product_id": 101, "name": "Headphones", "category": "Accessories", "price": 99.99},
    {"product_id": 202, "name": "Smartwatch", "category": "Electronics", "price": 299.99}
]

@app.get("/products/search", tags=["Task 3.2"])
def search_products(keyword: str, category: Optional[str] = None, limit: int = 10):
    """Задание 3.2: Поиск продуктов. ВАЖНО: Этот маршрут должен быть выше /product/{id}"""
    results = []
    for product in sample_products:
        if keyword.lower() in product['name'].lower():
            if category is None or product['category'] == category:
                results.append(product)
    return results[:limit]

@app.get("/product/{product_id}", tags=["Task 3.2"])
def get_product(product_id: int):
    """Задание 3.2: Получение продукта по ID"""
    for product in sample_products:
        if product['product_id'] == product_id:
            return product
    raise HTTPException(status_code=404, detail="Product not found")


# ==========================================
# ЗАДАНИЯ 5.1 - 5.3 (Аутентификация и Сессии)
# ==========================================

SECRET_KEY = "super-secret-key-for-kr2-change-in-production"
SESSION_COOKIE_NAME = "session_token"
SESSION_MAX_AGE = 300  # 5 минут жизни сессии
RENEW_THRESHOLD = 180  # 3 минуты порога обновления

class LoginRequest(BaseModel):
    username: str
    password: str

# Простая база пользователей для теста
USERS_DB = {
    "user123": {"username": "user123", "password": "password123", "info": "Profile info for user123"}
}

def sign_data(data: str) -> str:
    """Создает HMAC подпись данных"""
    signature = hmac.new(
        SECRET_KEY.encode(),
        data.encode(),
        hashlib.sha256
    ).hexdigest()
    return signature

def create_session_token(user_id: str) -> str:
    """Создает токен формата <user_id>.<timestamp>.<signature>"""
    timestamp = int(time.time())
    data_to_sign = f"{user_id}.{timestamp}"
    signature = sign_data(data_to_sign)
    return f"{data_to_sign}.{signature}"

def verify_session_token(token: str) -> dict:
    """Проверяет токен и возвращает данные. Выбрасывает 401 при ошибке."""
    try:
        parts = token.split('.')
        if len(parts) != 3:
            raise ValueError("Invalid token format")
        
        user_id, timestamp_str, signature = parts
        timestamp = int(timestamp_str)
        
        # Проверка подписи
        data_to_sign = f"{user_id}.{timestamp}"
        expected_signature = sign_data(data_to_sign)
        
        if not hmac.compare_digest(expected_signature, signature):
            raise HTTPException(status_code=401, detail="Invalid session")
        
        # Проверка времени жизни
        current_time = int(time.time())
        age = current_time - timestamp
        
        if age >= SESSION_MAX_AGE:
            raise HTTPException(status_code=401, detail="Session expired")
            
        return {"user_id": user_id, "timestamp": timestamp}
        
    except (ValueError, IndexError):
        raise HTTPException(status_code=401, detail="Invalid session")

@app.post("/login", tags=["Task 5.1-5.3"])
def login(login_data: LoginRequest, response: Response):
    """Задание 5.1-5.3: Вход в систему и установка куки"""
    user = USERS_DB.get(login_data.username)
    
    if not user or user['password'] != login_data.password:
        raise HTTPException(status_code=401, detail="Incorrect username or password")
    
    # Генерируем UUID для пользователя (в реальном проекте берется из БД)
    # Для демо используем постоянный UUID для этого юзера
    user_uuid = "550e8400-e29b-41d4-a716-446655440000" 
    
    token = create_session_token(user_uuid)
    
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=token,
        httponly=True,
        secure=False, # В продакшене True
        max_age=SESSION_MAX_AGE,
        samesite="lax"
    )
    
    return {"message": "Logged in successfully"}

@app.get("/profile", tags=["Task 5.1-5.3"])
def get_profile(request: Request, response: Response):
    """Задание 5.3: Защищенный маршрут с логикой продления сессии"""
    token = request.cookies.get(SESSION_COOKIE_NAME)
    
    if not token:
        raise HTTPException(status_code=401, detail="Unauthorized")
    
    session_data = verify_session_token(token)
    user_id = session_data['user_id']
    last_active = session_data['timestamp']
    
    current_time = int(time.time())
    time_since_last_active = current_time - last_active
    
    # Логика обновления куки (Задание 5.3)
    # Если прошло >= 3 мин и < 5 мин -> обновляем куку
    if time_since_last_active >= RENEW_THRESHOLD and time_since_last_active < SESSION_MAX_AGE:
        new_token = create_session_token(user_id)
        response.set_cookie(
            key=SESSION_COOKIE_NAME,
            value=new_token,
            httponly=True,
            secure=False,
            max_age=SESSION_MAX_AGE,
            samesite="lax"
        )
    
    return {
        "user_id": user_id,
        "info": "Profile info for authenticated user",
        "last_active_timestamp": last_active
    }


# ==========================================
# ЗАДАНИЯ 5.4 и 5.5 (Работа с заголовками)
# ==========================================

class CommonHeaders(BaseModel):
    user_agent: str = Field(..., alias="User-Agent")
    accept_language: str = Field(..., alias="Accept-Language")

    class Config:
        populate_by_name = True

def get_common_headers(
    user_agent: Optional[str] = Header(None, alias="User-Agent"),
    accept_language: Optional[str] = Header(None, alias="Accept-Language")
) -> CommonHeaders:
    """Зависимость для проверки наличия обязательных заголовков"""
    if not user_agent:
        raise HTTPException(status_code=400, detail="Missing User-Agent header")
    if not accept_language:
        raise HTTPException(status_code=400, detail="Missing Accept-Language header")
    
    return CommonHeaders(user_agent=user_agent, accept_language=accept_language)

@app.get("/headers", tags=["Task 5.4-5.5"])
def get_headers(headers: CommonHeaders = Depends(get_common_headers)):
    """Задание 5.4: Возврат заголовков"""
    return {
        "User-Agent": headers.user_agent,
        "Accept-Language": headers.accept_language
    }

@app.get("/info", tags=["Task 5.4-5.5"])
def get_info(response: Response, headers: CommonHeaders = Depends(get_common_headers)):
    """
    Задание 5.5: Возврат заголовков + сообщение + кастомный заголовок ответа.
    ИСПРАВЛЕНИЕ: response: Response стоит ПЕРЕД аргументом с Depends, 
    либо можно оставить как есть, если у Response нет дефолта, но Depends имеет.
    В Python аргументы без дефолта не могут идти после аргументов с дефолтом.
    Depends(get_common_headers) имеет дефолтное значение (результат вызова зависимости).
    Поэтому response: Response (без дефолта) должен стоять ДО headers.
    """
    current_time = datetime.datetime.now().isoformat()
    response.headers["X-Server-Time"] = current_time
    
    return {
        "message": "Добро пожаловать! Ваши заголовки успешно обработаны.",
        "headers": {
            "User-Agent": headers.user_agent,
            "Accept-Language": headers.accept_language
        }
    }

# Корневой маршрут для удобства
@app.get("/", tags=["Root"])
def read_root():
    return {"message": "Артур Геннадьевич, доброго времени суток. Перейдите на http://127.0.0.1:8000/docs для ознакомления с контрольной."}