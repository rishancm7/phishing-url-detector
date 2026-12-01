import ipaddress 
from datetime import datetime
class URLchecker:
   def __init__(self,url):
      self.__url=url

   def check_length(self):
      url_length=len(self.__url)
      print("URL length:",url_length)

      if url_length>75:
        print("Warning URL is unusually long")
        return 1
      else:
        print("URL length looks normal")
        return 0 


   def check_https(self):
     if self.__url.lower().startswith("https://"):
        print("HTTPS: present")
        return 0
     else:
        print("HTTPS: Not present")
        return 1
   def check_ip(self):
    try:
    
         domain = self.__url.split("//")[1].split("/")[0]
         domain = domain.split(":")[0]
         domain = domain.split("@")[-1] 
         ipaddress.ip_address(domain)
         print("IP Address: Detected")
         return 2
    except ValueError:
     print("IP Address:Not detected")
     return 0

   def check_keywords(self):

    keyword_score=0
    suspicious_keywords=["login"
                     ,"update"
                     ,"bank"
                     ,"secure"
                     ,"password"
                     ,"account"
                     ,"verify"]

    for keyword in suspicious_keywords:
      if keyword in self.__url.lower():
        print("Suspicious keyword detected:",keyword)
        keyword_score+=1
    keyword_score=min(keyword_score,2)
    return keyword_score

   def check_at_symbol(self):

     if "@" in self.__url:
      print("suspicious symbol detected:@")
      return 2
     else:
      print("suspicious symbol @:not detected")
      return 0



   def check_subdomain(self):
     domain=self.__url.split("//")[1].split("/")[0]
     domain=domain.split(":")[0]
     domain = domain.split("@")[-1]
     print("Domain:",domain)
  
     domain_parts=domain.split(".")

     print("Domain_parts:",len(domain_parts))
  
     try:
       ipaddress.ip_address(domain)
       print("IP address detected,skipping subdomain check")
       return 0
     except ValueError:
       if len(domain_parts)>3:
        print("Warning:Unusual number of subdomains")
        return 1
       else:
        print("subdomain looks normal")
        return 0
       
   def check_suspicious_pattern(self):
    if self.__url.count("//")>1:
        print("Suspicious pattern detected://")
        return 1 
    else:
        print("No Suspicious pattern detected")
        return 0
   
   

   def check_url(self):
       print("Checking URL:",self.__url)
       if self.__url.lower().startswith("http://") or self.__url.lower().startswith("https://"):
             domain = self.__url.split("//")[1].split("/")[0]
             if domain:
               print("Valid URL format")
             else:
               print("Invalid URL format")
               return  
       else:
         print("Invalid URL format")
         return 
      
       risk_score = 0
       risk_score += self.check_length()
       risk_score += self.check_https()
       risk_score += self.check_ip()
       risk_score += self.check_keywords()
       risk_score += self.check_at_symbol()
       risk_score += self.check_subdomain()
       risk_score += self.check_suspicious_pattern()
      
       print("Risk score:", risk_score)
       result = classify_url(risk_score)
      
       print("Result:", result)

       timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

       with open("results.txt", "a") as file:
        file.write(self.__url+"|"+str(risk_score)+"|"+result+"|"+timestamp+"\n")
        
       print("data added successfully")


def classify_url(risk_score):
  
      if risk_score <= 1:
       return "SAFE"
      elif risk_score <= 4:
       return "Suspicious"
      else:
       return "POTENTIALLY PHISHING" 


def format_scan_line(line):

    parts = line.strip().split("|")

    if len(parts) < 3:
         return line.strip()

    url, score, result = parts[0], parts[1], parts[2]

    output = (
        f"URL    : {url}\n"
        f"Score  : {score}\n"
        f"Result : {result}\n"
    )

    if len(parts) >= 4:
        timestamp = parts[3]
        output += f"Scanned: {timestamp}\n"

    output += ("-" * 40)
    return output


def view_history():
      try:
        with open("results.txt", "r") as file:
           lines = file.readlines()
        if lines:
            for line in lines:
                print(format_scan_line(line))
        else:
            print("No scan history yet.")
      except FileNotFoundError:
        print("No scan history yet. Scan a URL first.")


def delete_history():
    with open("results.txt","w") as file:
      pass
    print("History deleted Successfully")


def total_scan():
    try:
        with open("results.txt","r") as file:
         lines = file.readlines()
         count=len(lines)
        print("Total Scan Done:",count)
    except FileNotFoundError:
        print("No Scan History Yet.")


def show_suspicious():
    try:
      with open("results.txt","r") as file:
       lines=file.readlines()
      Found=False
      for line in lines:
         part=line.split("|")
         result=part[2].strip()
         if result == "Suspicious" or result == "POTENTIALLY PHISHING":
            print(format_scan_line(line))
            Found=True
      if not Found:
         print("No suspicious URLs found.")

    except FileNotFoundError:
      print("No Scan History Yet.")


def read_all_scans():
    """Reads results.txt directly and returns a list of dicts — one per
    scan — so the GUI's tables can be populated without going through the
    print()-based functions above. Works with old 3-field lines (no
    timestamp yet) and new 4-field lines alike."""
    scans = []
    try:
        with open("results.txt", "r") as file:
            lines = file.readlines()
    except FileNotFoundError:
        return scans

    for line in lines:
        parts = line.strip().split("|")
        if len(parts) < 3:
            continue
        url, score, result = parts[0], parts[1], parts[2]
        timestamp = parts[3] if len(parts) >= 4 else "-"
        scans.append({"url": url, "score": score, "result": result, "timestamp": timestamp})
    return scans










