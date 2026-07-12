| Aspecto                             | Valor                                                                          |
| ----------------------------------- | ------------------------------------------------------------------------------ |
| CSV con data exfiltration           | udp_complete                                                                   |
| Aparece en tcp_complete             | False                                                                          |
| Aparece en tcp_nocomplete           | False                                                                          |
| Aparece en udp_complete             | True                                                                           |
| Flujos data exfiltration            | 14668                                                                          |
| Rango temporal                      | 2022-01-15 00:00:03.117595904 -> 2022-01-17 09:04:47.678829056                 |
| Bytes / paquetes                    | 7558720 bytes / 29344 packets                                                  |
| Mediana por flow                    | 515.0 bytes, 2.0 packets                                                       |
| Ventana oficial dnsteal             | 2022-01-17 09:04:48 -> 2022-01-17 10:00:00                                     |
| Flujos dentro/fuera ventana oficial | 0 dentro, 14668 antes, 0 despues                                               |
| DNS benigno raw                     | 79442 flows, media 288.7318 bytes/flow                                         |
| Conclusion raw                      | data_exfiltration_es_udp_53_y_presenta_patrones_netflow_cercanos_a_dns_benigno |
