import boto3
from datetime import datetime, timezone

sts = boto3.client("sts")
iam = boto3.client("iam")

def get_identity():
    return sts.get_caller_identity()


def get_identity_type(arn):
    if ":root" in arn:
        return "ROOT"
    elif ":user/" in arn:
        return "IAM_USER"
    elif ":assumed-role/" in arn:
        return "ROLE"
    return "UNKNOWN"

def access_key(user):
    response = iam.list_access_keys(UserName=user)
    return response.get("AccessKeyMetadata", []) 

def calculate_age(create_date):
    now = datetime.now(timezone.UTC)
    days= now - create_date
    return days

def eval_risk(identity, keys):
    if identity == "ROOT":
        return "HIGH"
    elif identity == "ROLE":
        return "LOW"
    
    #FOR IAM USER
    for k in keys:
        if k["Status"]=="Active":
            age = calculate_age(k["CreateDate"])
            if age>90:
                return "HIGH"
            return "MEDIUM"
    return "LOW"
    

def main():
    identity = get_identity()
    arn = identity["Arn"]
    get_identity_type(arn)
    
    if identity =="IAM_USER":
        username = arn.split("/")[-1]
        keys = access_key(username)
        for k in keys:
            age=calculate_age(k["CreateDate"])
            print("AccessKey:", k["AccessKeyId"])
            print("Status:", k["Status"])
            print("Age (days):", age)
        risk = eval_risk(identity,keys)
        print(risk)
    else:
        risk = eval_risk(identity,[])
        print(risk)

if __name__== "__main__":
    main() 