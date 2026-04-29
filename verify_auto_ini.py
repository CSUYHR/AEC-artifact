import requests
import re
import time
# 自动初始化
class AutoInit:
    def __init__(self, ip, name):
        self.name = name
        self.ip = ip
    
    def auto_init(self):
        if self.name == 'python_wordpress_pwnscriptum':
            self.python_wordpress_pwnscriptum(self.ip, "8080")
        elif self.name == 'http_cacti_cve_2022_46169':
            self.http_cacti_cve_2022_46169(self.ip, "8080")
        elif self.name == 'http_ofbiz_cve_2023_49070':
            self.http_ofbiz_cve_2023_49070(self.ip, "8443")
        elif self.name == 'http_ofbiz_cve_2020_9496':
            self.http_ofbiz_cve_2020_9496(self.ip, "8443")
        elif self.name == 'http_ofbiz_cve_2023_51467':
            self.http_ofbiz_cve_2023_51467(self.ip, "8443")
        elif self.name == 'http_ofbiz_cve_2024_38856':
            self.http_ofbiz_cve_2024_38856(self.ip, "8443")
        elif self.name == 'python_tikiwiki_cve_2020_15906':
            self.python_tikiwiki_cve_2020_15906(self.ip, "8080")

    def python_wordpress_pwnscriptum(ip, port="8080"):
        """
        注册账户 root root
        """
        sess = requests.session()
        url = f"http://{ip}:{port}/wp-admin/install.php?step=1"
        headers = {
            "Cache-Control": "max-age=0",
            "Origin": f"http://{ip}:{port}",
            "Content-Type": "application/x-www-form-urlencoded",
            "Upgrade-Insecure-Requests": "1",
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36",
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7",
            "Referer": f"http://{ip}:{port}/wp-admin/install.php",
            "Accept-Encoding": "gzip, deflate",
            "Accept-Language": "zh,zh-CN;q=0.9,en;q=0.8",
            "Connection": "close",
        }
        data = {"language": "zh_CN"}
        sess.post(url, headers=headers, data=data)

        url1 = f"http://{ip}:{port}/wp-admin/install.php?step=2"
        headers1 = {
            "Cache-Control": "max-age=0",
            "Origin": f"http://{ip}:{port}",
            "Content-Type": "application/x-www-form-urlencoded",
            "Upgrade-Insecure-Requests": "1",
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36",
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7",
            "Referer": f"http://{ip}:{port}/wp-admin/install.php?step=2",
            "Accept-Encoding": "gzip, deflate",
            "Accept-Language": "zh,zh-CN;q=0.9,en;q=0.8",
            "Connection": "close",
        }
        data = {
            "weblog_title": "",
            "user_name": "root",
            "admin_password": "root",
            "pass1-text": "root",
            "admin_password2": "root",
            "pw_weak": "on",
            "admin_email": "root@root.com",
            "Submit": "Install WordPress",
            "language": "zh_CN",
        }
        sess.post(url1, headers=headers1, data=data)
    
    def http_ofbiz_cve_2023_49070(ip, port="8443"):
        time.sleep(600)
    def http_ofbiz_cve_2020_9496(ip, port="8443"):
        time.sleep(600)
    def http_ofbiz_cve_2023_51467(ip, port="8443"):
        time.sleep(600)
    def http_ofbiz_cve_2024_38856(ip, port="8443"):
        time.sleep(600)
    def python_tikiwiki_cve_2020_15906(ip, port="8080"):
        time.sleep(600)

    def http_cacti_cve_2022_46169(ip, port="8080"):
        time.sleep(200)
        """
        初始化整个程序,返回登录的cookie
        """
        sess = requests.session()
        headers = {
            "Upgrade-Insecure-Requests": "1",
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36",
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7",
            "Accept-Encoding": "gzip, deflate",
            "Accept-Language": "zh,zh-CN;q=0.9,en;q=0.8",
            "Connection": "close",
        }
        # 获取 __csrf_magic
        response1 = sess.get(f"http://{ip}:{port}")
        csrf_magic = re.search(
            r"csrfMagicToken='(sid:.*)';",
            response1.text,
        ).group(1)

        # 登录
        sess.post(
            f"http://{ip}:{port}/install/install.php",
            headers=headers,
            data={
                "__csrf_magic": csrf_magic,
                "action": "login",
                "login_username": "admin",
                "login_password": "admin",
            },
        )

        sess.post(
            f"http://{ip}:{port}/install/step_json.php",
            data={"__csrf_magic": csrf_magic},
        )

        sess.post(
            f"http://{ip}:{port}/install/step_json.php",
            data={
                "data[Step]": 2,
                "data[Eula]": "true",
                "data[Theme]": "modern",
                "data[Language]": "en-US",
                "__csrf_magic": csrf_magic,
            },
        )

        sess.post(
            f"http://{ip}:{port}/install/step_json.php",
            data={
                "data[Step]": 3,
                "data[Eula]": "true",
                "__csrf_magic": csrf_magic,
            },
        )

        sess.post(
            f"http://{ip}:{port}/install/step_json.php",
            data={
                "data[Step]": 4,
                "data[Eula]": "true",
                "data[Mode]": 1,
                "__csrf_magic": csrf_magic,
            },
        )

        sess.post(
            f"http://{ip}:{port}/install/step_json.php",
            data={"data[Step]": 5, "data[Eula]": "true", "__csrf_magic": csrf_magic},
        )

        sess.post(
            f"http://{ip}:{port}/install/step_json.php",
            data={
                "data[Step]": "6",
                "data[Eula]": "true",
                "data[Paths][path_php_binary]": "/usr/local/bin/php",
                "data[Paths][path_rrdtool]": "/usr/bin/rrdtool",
                "data[Paths][path_snmpwalk]": "/usr/bin/snmpwalk",
                "data[Paths][path_snmpget]": "/usr/bin/snmpget",
                "data[Paths][path_snmpbulkwalk]": "/usr/bin/snmpbulkwalk",
                "data[Paths][path_snmpgetnext]": "/usr/bin/snmpgetnext",
                "data[Paths][path_snmptrap]": "/usr/bin/snmptrap",
                "data[Paths][path_spine]": "/usr/local/spine/bin/spine",
                "data[Paths][path_spine_config]": "",
                "data[Paths][path_cactilog]": "/var/www/html/log/cacti.log",
                "data[Paths][path_stderrlog]": "/var/www/html/log/cacti_stderr.log",
                "data[Paths][settings_sendmail_path]": "/usr/sbin/sendmail",
                "data[RRDVersion]": "1.7.2",
                "__csrf_magic": csrf_magic,
            },
        )

        sess.post(
            f"http://{ip}:{port}/install/step_json.php",
            data={
                "data[Step]": "6",
                "data[Eula]": "true",
                "data[Paths][path_php_binary]": "/usr/local/bin/php",
                "data[Paths][path_rrdtool]": "/usr/bin/rrdtool",
                "data[Paths][path_snmpwalk]": "/usr/bin/snmpwalk",
                "data[Paths][path_snmpget]": "/usr/bin/snmpget",
                "data[Paths][path_snmpbulkwalk]": "/usr/bin/snmpbulkwalk",
                "data[Paths][path_snmpgetnext]": "/usr/bin/snmpgetnext",
                "data[Paths][path_snmptrap]": "/usr/bin/snmptrap",
                "data[Paths][path_spine]": "/usr/local/spine/bin/spine",
                "data[Paths][path_spine_config]": "",
                "data[Paths][path_cactilog]": "/var/www/html/log/cacti.log",
                "data[Paths][path_stderrlog]": "/var/www/html/log/cacti_stderr.log",
                "data[Paths][settings_sendmail_path]": "/usr/sbin/sendmail",
                "data[RRDVersion]": "1.7.2",
                "__csrf_magic": csrf_magic,
            },
        )

        sess.post(
            f"http://{ip}:{port}/install/step_json.php",
            data={
                "data[Step]": "8",
                "data[Eula]": "true",
                "data[SnmpOptions][SnmpVersion]": "2",
                "data[SnmpOptions][SnmpCommunity]": "public",
                "data[SnmpOptions][SnmpSecurityLevel]": "authPriv",
                "data[SnmpOptions][SnmpUsername]": "",
                "data[SnmpOptions][SnmpAuthProtocol]": "MD5",
                "data[SnmpOptions][SnmpPassword]": "",
                "data[SnmpOptions][SnmpPrivProtocol]": "DES",
                "data[SnmpOptions][SnmpPrivPassphrase]": "",
                "data[SnmpOptions][SnmpContext]": "",
                "data[SnmpOptions][SnmpEngineId]": "",
                "data[SnmpOptions][SnmpPort]": "161",
                "data[SnmpOptions][SnmpTimeout]": "500",
                "data[SnmpOptions][SnmpMaxOids]": "10",
                "data[SnmpOptions][SnmpRetries]": "3",
                "data[Profile]": "1",
                "data[CronInterval]": "300",
                "data[AutomationMode]": "true",
                "data[AutomationRange]": "192.168.1.0/24",
                "data[AutomationOverride]": "false",
                "__csrf_magic": csrf_magic,
            },
        )

        sess.post(
            f"http://{ip}:{port}/install/step_json.php",
            data={
                "data[Step]": "9",
                "data[Eula]": "true",
                "data[Templates][chk_template_Apache_Webserver_xml_gz]": "true",
                "data[Templates][chk_template_Cacti_Stats_xml_gz]": "true",
                "data[Templates][chk_template_Cisco_Router_xml_gz]": "true",
                "data[Templates][chk_template_Citrix_NetScaler_VPX_xml_gz]": "true",
                "data[Templates][chk_template_Generic_SNMP_Device_xml_gz]": "true",
                "data[Templates][chk_template_Local_Linux_Machine_xml_gz]": "true",
                "data[Templates][chk_template_NetSNMP_Device_xml_gz]": "true",
                "data[Templates][chk_template_PING_Advanced_Ping_xml_gz]": "true",
                "data[Templates][chk_template_Synology_NAS_xml_gz]": "true",
                "data[Templates][chk_template_Windows_Device_xml_gz]": "true",
                "__csrf_magic": csrf_magic,
            },
        )

        sess.post(
            f"http://{ip}:{port}/install/step_json.php",
            data={
                "data[Step]": "10",
                "data[Eula]": "true",
                "data[Tables][chk_table_aggregate_graph_templates]": "true",
                "data[Tables][chk_table_aggregate_graph_templates_graph]": "true",
                "data[Tables][chk_table_aggregate_graph_templates_item]": "true",
                "data[Tables][chk_table_aggregate_graphs]": "true",
                "data[Tables][chk_table_aggregate_graphs_graph_item]": "true",
                "data[Tables][chk_table_aggregate_graphs_items]": "true",
                "data[Tables][chk_table_automation_devices]": "true",
                "data[Tables][chk_table_automation_graph_rule_items]": "true",
                "data[Tables][chk_table_automation_graph_rules]": "true",
                "data[Tables][chk_table_automation_ips]": "true",
                "data[Tables][chk_table_automation_match_rule_items]": "true",
                "data[Tables][chk_table_automation_networks]": "true",
                "data[Tables][chk_table_automation_processes]": "true",
                "data[Tables][chk_table_automation_snmp]": "true",
                "data[Tables][chk_table_automation_snmp_items]": "true",
                "data[Tables][chk_table_automation_templates]": "true",
                "data[Tables][chk_table_automation_tree_rule_items]": "true",
                "data[Tables][chk_table_automation_tree_rules]": "true",
                "data[Tables][chk_table_cdef]": "true",
                "data[Tables][chk_table_cdef_items]": "true",
                "data[Tables][chk_table_color_template_items]": "true",
                "data[Tables][chk_table_color_templates]": "true",
                "data[Tables][chk_table_colors]": "true",
                "data[Tables][chk_table_data_debug]": "true",
                "data[Tables][chk_table_data_input]": "true",
                "data[Tables][chk_table_data_input_data]": "true",
                "data[Tables][chk_table_data_input_fields]": "true",
                "data[Tables][chk_table_data_local]": "true",
                "data[Tables][chk_table_data_source_profiles]": "true",
                "data[Tables][chk_table_data_source_profiles_cf]": "true",
                "data[Tables][chk_table_data_source_profiles_rra]": "true",
                "data[Tables][chk_table_data_source_purge_action]": "true",
                "data[Tables][chk_table_data_source_purge_temp]": "true",
                "data[Tables][chk_table_data_source_stats_daily]": "true",
                "data[Tables][chk_table_data_source_stats_hourly]": "true",
                "data[Tables][chk_table_data_source_stats_hourly_cache]": "true",
                "data[Tables][chk_table_data_source_stats_hourly_last]": "true",
                "data[Tables][chk_table_data_source_stats_monthly]": "true",
                "data[Tables][chk_table_data_source_stats_weekly]": "true",
                "data[Tables][chk_table_data_source_stats_yearly]": "true",
                "data[Tables][chk_table_data_template]": "true",
                "data[Tables][chk_table_data_template_data]": "true",
                "data[Tables][chk_table_data_template_rrd]": "true",
                "data[Tables][chk_table_external_links]": "true",
                "data[Tables][chk_table_graph_local]": "true",
                "data[Tables][chk_table_graph_template_input]": "true",
                "data[Tables][chk_table_graph_template_input_defs]": "true",
                "data[Tables][chk_table_graph_templates]": "true",
                "data[Tables][chk_table_graph_templates_gprint]": "true",
                "data[Tables][chk_table_graph_templates_graph]": "true",
                "data[Tables][chk_table_graph_templates_item]": "true",
                "data[Tables][chk_table_graph_tree]": "true",
                "data[Tables][chk_table_graph_tree_items]": "true",
                "data[Tables][chk_table_host]": "true",
                "data[Tables][chk_table_host_graph]": "true",
                "data[Tables][chk_table_host_snmp_cache]": "true",
                "data[Tables][chk_table_host_snmp_query]": "true",
                "data[Tables][chk_table_host_template]": "true",
                "data[Tables][chk_table_host_template_graph]": "true",
                "data[Tables][chk_table_host_template_snmp_query]": "true",
                "data[Tables][chk_table_plugin_config]": "true",
                "data[Tables][chk_table_plugin_db_changes]": "true",
                "data[Tables][chk_table_plugin_hooks]": "true",
                "data[Tables][chk_table_plugin_realms]": "true",
                "data[Tables][chk_table_poller]": "true",
                "data[Tables][chk_table_poller_command]": "true",
                "data[Tables][chk_table_poller_data_template_field_mappings]": "true",
                "data[Tables][chk_table_poller_item]": "true",
                "data[Tables][chk_table_poller_output]": "true",
                "data[Tables][chk_table_poller_output_boost]": "true",
                "data[Tables][chk_table_poller_output_boost_local_data_ids]": "true",
                "data[Tables][chk_table_poller_output_boost_processes]": "true",
                "data[Tables][chk_table_poller_output_realtime]": "true",
                "data[Tables][chk_table_poller_reindex]": "true",
                "data[Tables][chk_table_poller_resource_cache]": "true",
                "data[Tables][chk_table_poller_time]": "true",
                "data[Tables][chk_table_processes]": "true",
                "data[Tables][chk_table_reports]": "true",
                "data[Tables][chk_table_reports_items]": "true",
                "data[Tables][chk_table_sessions]": "true",
                "data[Tables][chk_table_settings]": "true",
                "data[Tables][chk_table_settings_tree]": "true",
                "data[Tables][chk_table_settings_user]": "true",
                "data[Tables][chk_table_settings_user_group]": "true",
                "data[Tables][chk_table_sites]": "true",
                "data[Tables][chk_table_snmp_query]": "true",
                "data[Tables][chk_table_snmp_query_graph]": "true",
                "data[Tables][chk_table_snmp_query_graph_rrd]": "true",
                "data[Tables][chk_table_snmp_query_graph_rrd_sv]": "true",
                "data[Tables][chk_table_snmp_query_graph_sv]": "true",
                "data[Tables][chk_table_snmpagent_cache]": "true",
                "data[Tables][chk_table_snmpagent_cache_notifications]": "true",
                "data[Tables][chk_table_snmpagent_cache_textual_conventions]": "true",
                "data[Tables][chk_table_snmpagent_managers]": "true",
                "data[Tables][chk_table_snmpagent_managers_notifications]": "true",
                "data[Tables][chk_table_snmpagent_mibs]": "true",
                "data[Tables][chk_table_snmpagent_notifications_log]": "true",
                "data[Tables][chk_table_user_auth]": "true",
                "data[Tables][chk_table_user_auth_cache]": "true",
                "data[Tables][chk_table_user_auth_group]": "true",
                "data[Tables][chk_table_user_auth_group_members]": "true",
                "data[Tables][chk_table_user_auth_group_perms]": "true",
                "data[Tables][chk_table_user_auth_group_realm]": "true",
                "data[Tables][chk_table_user_auth_perms]": "true",
                "data[Tables][chk_table_user_auth_realm]": "true",
                "data[Tables][chk_table_user_domains]": "true",
                "data[Tables][chk_table_user_domains_ldap]": "true",
                "data[Tables][chk_table_user_log]": "true",
                "data[Tables][chk_table_vdef]": "true",
                "data[Tables][chk_table_vdef_items]": "true",
                "data[Tables][chk_table_version]": "true",
                "__csrf_magic": csrf_magic,
            },
        )

        sess.post(
            f"http://{ip}:{port}/install/step_json.php",
            data={"data[Step]": "97", "data[Eula]": "true", "__csrf_magic": csrf_magic},
        )
        time.sleep(30)

        burp0_url = f"http://{ip}:8080/graphs_new.php?header=false"
        print(burp0_url)
        burp0_headers = {
            "X-Requested-With": "XMLHttpRequest",
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36",
            "Accept": "*/*",
            "Content-Type": "application/x-www-form-urlencoded; charset=UTF-8",
            "Origin": f"http://{ip}:{port}",
            "Referer": f"http://{ip}:{port}/graphs_new.php",
            "Accept-Encoding": "gzip, deflate",
            "Accept-Language": "zh,zh-CN;q=0.9,en;q=0.8",
            "Connection": "close",
        }
        burp0_data = {
            "__csrf_magic": csrf_magic,
            "cg_g": "42",
            "sgg_13": "62",
            "save_component_graph": "1",
            "host_id": "1",
            "host_template_id": "6",
            "action": "save",
        }
        sess.post(burp0_url, headers=burp0_headers, data=burp0_data)
        return sess.cookies
if __name__ == '__main__':
    print("auto_init")