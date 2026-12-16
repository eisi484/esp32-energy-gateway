#pragma once

/**
 * @brief Start the Hichi IR SML reader task on UART2.
 *        Reads SML frames (9600 8N1) from the Hichi RX/TX head and updates
 *        g_data with 3-phase power/energy data for Shelly 3EM Pro emulation.
 */
void hichi_sml_start(void);
