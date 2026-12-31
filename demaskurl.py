import argparse
import json
import time
from colorama import Fore, Style, init
from modules.detector import analyze_url
from modules.masker import mask_url_demo
from modules.ai_analyzer import explain_with_gemini

init(autoreset=True)

BANNER = f"""{Fore.RED}{Style.BRIGHT}
 ╔════════════════════════════════════════════════════════════════════════╗
 ║  {Fore.GREEN}██████╗ ███████╗███╗   ███╗ █████╗ ███████╗██╗  ██╗{Fore.RED}                   ║
 ║  {Fore.GREEN}██╔══██╗██╔════╝████╗ ████║██╔══██╗██╔════╝██║ ██╔╝{Fore.RED}                   ║
 ║  {Fore.GREEN}██║  ██║█████╗  ██╔████╔██║███████║███████╗█████╔╝ {Fore.GREEN}  [URL]{Fore.RED}            ║
 ║  {Fore.RED}██║  ██║██╔══╝  ██║╚██╔╝██║██╔══██║╚════██║██╔═██╗ {Fore.WHITE}  Developed by{Fore.RED}     ║
 ║  {Fore.RED}██████╔╝███████╗██║ ╚═╝ ██║██║  ██║███████║██║  ██╗{Fore.YELLOW}    >> SAM <<{Fore.RED}      ║
 ║  {Fore.RED}╚═════╝ ╚══════╝╚═╝     ╚═╝╚═╝  ╚═╝╚══════╝╚═╝  ╚═╝{Fore.RED}                   ║
 ╠════════════════════════════════════════════════════════════════════════╣
 ║  {Fore.GREEN}[+] {Fore.WHITE}Phishing Detection & URL Masking Analyzer {Fore.RED}| {Fore.GREEN}v1.0{Fore.RED}                  ║
 ║  {Fore.GREEN}[+] {Fore.WHITE}Mode: {Fore.RED}Kali CLI Defensive Security          {Fore.RED}| {Fore.GREEN}DeMaskURL by SAM{Fore.RED}      ║
 ╚════════════════════════════════════════════════════════════════════════╝{Style.RESET_ALL}
"""
def print_scan_result(result: dict):
    score = result["risk_score"]
    verdict = result["verdict"]
    color = Fore.GREEN if verdict == "SAFE" else (Fore.YELLOW if verdict == "SUSPICIOUS" else Fore.RED)

    filled = int(score / 10)
    bar = "█" * filled + "░" * (10 - filled)

    print(f"\n{Fore.RED}┌──[{Fore.GREEN}SCAN REPORT{Fore.RED}]─────────────────────────────────────────")
    print(f"{Fore.RED}│ {Fore.WHITE}Target URL  :{Style.RESET_ALL} {result['url']}")
    print(f"{Fore.RED}│ {Fore.WHITE}Domain      :{Style.RESET_ALL} {result['domain']}")
    print(f"{Fore.RED}│ {Fore.WHITE}Risk Meter  :{Style.RESET_ALL} {color}[{bar}] {score}/100  -->  [{verdict}]{Style.RESET_ALL}")
    print(f"{Fore.RED}├──[{Fore.GREEN}FINDINGS{Fore.RED}]────────────────────────────────────────────")
    for item in result["findings"]:
        print(f"{Fore.RED}│  {color}[*]{Style.RESET_ALL} {item}")
    print(f"{Fore.RED}└───────────────────────────────────────────────────────{Style.RESET_ALL}")

def main():
    print(BANNER)
    parser = argparse.ArgumentParser(description="DeMaskURL - URL Masking & Phishing Detection Tool")
    subparsers = parser.add_subparsers(dest="command", required=True)

    scan_parser = subparsers.add_parser("scan", help="Analyze a URL for phishing indicators")
    scan_parser.add_argument("url", help="Target URL to analyze")
    scan_parser.add_argument("--ai", action="store_true", help="Enable Gemini AI explanation")
    scan_parser.add_argument("-o", "--output", help="Save report to a JSON file")

    mask_parser = subparsers.add_parser("mask", help="Generate an educational URL masking demo")
    mask_parser.add_argument("url", help="Real target URL")
    mask_parser.add_argument("--fake", required=True, help="Legit-looking domain (e.g., google.com)")
    mask_parser.add_argument("--keyword", default="login", help="Social engineering keyword (default: login)")

    args = parser.parse_args()

    if args.command == "scan":
        print(f"{Fore.GREEN}[~] Initializing DeMaskURL engine...{Style.RESET_ALL}")
        time.sleep(0.3)
        print(f"{Fore.RED}[~] Analyzing target URL...{Style.RESET_ALL}")
        time.sleep(0.3)

        result = analyze_url(args.url)
        print_scan_result(result)

        if args.ai:
            print(f"\n{Fore.GREEN}{Style.BRIGHT}[+] Gemini AI Analysis:{Style.RESET_ALL}")
            print(explain_with_gemini(result))

        if args.output:
            with open(args.output, "w", encoding="utf-8") as f:
                json.dump(result, f, indent=4)
            print(f"\n{Fore.GREEN}[+] Report saved to {args.output}")

    elif args.command == "mask":
        demo = mask_url_demo(args.url, args.fake, args.keyword)
        print(f"{Fore.RED}[EDUCATIONAL DEMO ONLY]{Style.RESET_ALL}")
        print(f"{Fore.GREEN}Original URL :{Style.RESET_ALL} {demo['original_url']}")
        print(f"{Fore.GREEN}Masked Demo  :{Style.RESET_ALL} {Fore.RED}{demo['masked_demo']}")
        print(f"{Fore.GREEN}Security Note:{Style.RESET_ALL} {demo['note']}")

if __name__ == "__main__":
    main()
