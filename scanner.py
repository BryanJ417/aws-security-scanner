"""
AWS Cloud Security Scanner - Main Scanner Class
Author: Bryan Jorge
GitHub: github.com/BryanJ417/cloud-security-scanner
"""

import boto3
import os
from dotenv import load_dotenv
from datetime import datetime, timezone
from collections import defaultdict

from checks.s3_checks import S3SecurityChecker
from checks.ec2_checks import EC2SecurityChecker
from checks.iam_checks import IAMSecurityChecker
from checks.cloudtrail_checks import CloudTrailChecker
from checks.rds_checks import RDSSecurityChecker
from checks.ebs_checks import EBSSecurityChecker
from checks.vpc_checks import VPCSecurityChecker
from reports.report_generator import ReportGenerator

# Load environment variables
load_dotenv()


class AWSSecurityScanner:
    """Main scanner orchestrator class"""
    
    def __init__(self):
        """Initialize AWS clients and checkers"""
        self.access_key = os.getenv('AWS_ACCESS_KEY_ID')
        self.secret_key = os.getenv('AWS_SECRET_ACCESS_KEY')
        self.region = os.getenv('AWS_DEFAULT_REGION', 'us-east-1')
        
        # Validate credentials
        if not self.access_key or not self.secret_key:
            raise ValueError("AWS credentials not found. Please set AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY in .env file")
        
        # Initialize AWS clients
        try:
            self._init_aws_clients()
        except Exception as e:
            print(f"[-] Error initializing AWS clients: {str(e)}")
            print("[!] Check your AWS credentials in .env file")
            raise
        
        # Initialize findings storage
        self.findings = []
        self.scan_stats = {
            's3_buckets': 0,
            'security_groups': 0,
            'iam_users': 0,
            'rds_instances': 0,
            'ebs_volumes': 0,
            'vpcs': 0
        }
        
        # Initialize security checkers
        self._init_security_checkers()
        
    def _init_aws_clients(self):
        """Initialize all AWS service clients"""
        self.s3 = boto3.client('s3',
                              aws_access_key_id=self.access_key,
                              aws_secret_access_key=self.secret_key)
        
        self.ec2 = boto3.client('ec2',
                               aws_access_key_id=self.access_key,
                               aws_secret_access_key=self.secret_key,
                               region_name=self.region)
        
        self.iam = boto3.client('iam',
                               aws_access_key_id=self.access_key,
                               aws_secret_access_key=self.secret_key)
        
        self.cloudtrail = boto3.client('cloudtrail',
                                      aws_access_key_id=self.access_key,
                                      aws_secret_access_key=self.secret_key,
                                      region_name=self.region)
        
        self.rds = boto3.client('rds',
                               aws_access_key_id=self.access_key,
                               aws_secret_access_key=self.secret_key,
                               region_name=self.region)
        
        self.sts = boto3.client('sts',
                               aws_access_key_id=self.access_key,
                               aws_secret_access_key=self.secret_key)
    
    def _init_security_checkers(self):
        """Initialize all security checker classes"""
        self.s3_checker = S3SecurityChecker(self.s3, self.add_finding, self.scan_stats)
        self.ec2_checker = EC2SecurityChecker(self.ec2, self.add_finding, self.scan_stats)
        self.iam_checker = IAMSecurityChecker(self.iam, self.add_finding, self.scan_stats)
        self.cloudtrail_checker = CloudTrailChecker(self.cloudtrail, self.add_finding)
        self.rds_checker = RDSSecurityChecker(self.rds, self.add_finding, self.scan_stats)
        self.ebs_checker = EBSSecurityChecker(self.ec2, self.add_finding, self.scan_stats)
        self.vpc_checker = VPCSecurityChecker(self.ec2, self.add_finding, self.scan_stats)
        
    def add_finding(self, severity, resource_type, resource_name, issue, remediation, cis_control=None):
        """Add a security finding to the findings list"""
        finding = {
            'timestamp': datetime.now().isoformat(),
            'severity': severity,
            'resource_type': resource_type,
            'resource_name': resource_name,
            'issue': issue,
            'remediation': remediation,
            'cis_control': cis_control or 'N/A'
        }
        self.findings.append(finding)
    
    def run_scan(self):
        """Execute all security checks"""
        self._print_banner()
        self._print_account_info()
        
        start_time = datetime.now()
        
        # Run all security checks
        print("\n[*] Starting security checks...\n")
        
        self.s3_checker.check_all()
        self.ec2_checker.check_all()
        self.iam_checker.check_all()
        self.cloudtrail_checker.check_all()
        self.rds_checker.check_all()
        self.ebs_checker.check_all()
        self.vpc_checker.check_all()
        
        end_time = datetime.now()
        scan_duration = (end_time - start_time).total_seconds()
        
        self._print_scan_results(scan_duration)
        self._generate_reports()
        
    def _print_banner(self):
        """Print scanner banner"""
        print("\n" + "="*70)
        print("AWS CLOUD SECURITY SCANNER")
        print("Comprehensive Security Misconfiguration Detection")
        print("Author: Bryan Jorge")
        print("="*70)
        
    def _print_account_info(self):
        """Print AWS account information"""
        try:
            account_id = self.sts.get_caller_identity()['Account']
            print(f"\n[*] AWS Account ID: {account_id}")
            print(f"[*] Region: {self.region}")
        except Exception:
            print("\n[*] Scanning AWS Account...")
        
        print(f"[*] Scan started: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        
    def _print_scan_results(self, scan_duration):
        """Print scan completion summary"""
        print(f"\n{'='*70}")
        print(f"[+] Scan completed in {scan_duration:.2f} seconds")
        print(f"\n[+] Resources scanned:")
        for resource, count in self.scan_stats.items():
            print(f"    - {resource.replace('_', ' ').title()}: {count}")
        print(f"\n[+] Total findings: {len(self.findings)}")
        print(f"{'='*70}\n")
        
    def _generate_reports(self):
        """Generate all report formats"""
        report_gen = ReportGenerator(self.findings, self.scan_stats)
        
        # Generate console summary
        report_gen.display_console_summary()
        
        # Generate JSON report
        json_file = report_gen.generate_json_report()
        print(f"\n[+] JSON report saved: {json_file}")
        
        # Generate HTML report
        html_file = report_gen.generate_html_report()
        print(f"[+] HTML report saved: {html_file}")
        print(f"\n[*] Open {html_file} in your browser to view the detailed report")


if __name__ == "__main__":
    try:
        scanner = AWSSecurityScanner()
        scanner.run_scan()
    except KeyboardInterrupt:
        print("\n\n[!] Scan interrupted by user")
    except Exception as e:
        print(f"\n[-] Fatal error: {str(e)}")
        print("[!] Please check your configuration and try again")