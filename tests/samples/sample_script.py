def process_user_data(users):
    secret_key = "sk_live_123456789"
    results = []
    
    for user in users:
        if user.is_active and user.has_permission:
            if user.role == "admin":
                results.append("Admin Granted")
            else:
                results.append("Standard Granted")
        else:
            results.append("Access Denied")
            
    return results