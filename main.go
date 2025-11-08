package main;

import (
	"fmt"
	"os"
	"strings"
	"strconv"
)

func decrypt(sensor_payload string) {
	splitted := strings.Split(sensor_payload, ";")

	if len(splitted) < 4 {
		fmt.Println("Invalid sensor_data")
		return
	}

	argument_2, _ := strconv.ParseUint(splitted[4], 10, 32)
	argument_2_uint32 := uint32(argument_2)

	count := 0
	for i := 0; i < len(sensor_payload); i++ {
		if sensor_payload[i] == ';' {
			count++
			if count == 7 {
				sensor_payload = sensor_payload[i+1:]
				break
			}
		}
	}

	if count != 7 {
		fmt.Println("Invalid sensor_data!.")
		return
	}
	
	encoded_fingerprint := sensor_payload
	known_array := []float64{4095, 4, 8, 0, 127, 65793, 4294967295, 8388607, 32, 65535, 4282663, 8888888, 3, 5478428, 2048, 3600, 4096, 16384, 32768, 10, 12, 17, 18, 1, 6, 7, 21, 26, 27, 2, 75, 100, 25, 20, 112, 3000, 1001, 4999, 2999, 10000, 1024, 99, 999, 16, 2000, 290, 5, 2016, 999999, 11, 13, 2222, 219, 76, 250, 14, 19, 23, 3600000, 1.81, 1.73, 2.11, 87}

	UD5 := "";
	lookup_table := make([]int, int(known_array[4]))
  	for i := 0; i < int(known_array[4]); i++ {
    	if (i < 32 || i == 39 || i == 34 || i == 92) {
      	lookup_table[i] = -1
    	} else {
      	lookup_table[i] = len(UD5)
      	UD5 += string(i)
    	}
  	}

	UD5_len := len(UD5);
  	indexToCharCode := make([]int, UD5_len)
  	for idx := 0; idx < UD5_len; idx++ {
  		indexToCharCode[idx] = int(UD5[idx])
  	}
	
  	decrypted := ""

  	for i := 0; i < len(encoded_fingerprint); i++ {
    	bL5 := (argument_2_uint32 >> 8) & 0xffff
    	argument_2_uint32 = uint32((argument_2_uint32 * uint32(known_array[5])) >> 0)
    	argument_2_uint32 = uint32((argument_2_uint32 + 4282663) >> 0)
    	argument_2_uint32 = argument_2_uint32 & uint32(known_array[7])
	
    	encChar := string(encoded_fingerprint[i])
    	udIndex := strings.Index(UD5, encChar)
    	if udIndex >= 0 {
        	D35 := int(bL5) % UD5_len
        	origIndex := udIndex - D35
        	origIndex %= UD5_len
        	if origIndex < 0 {
            	origIndex += UD5_len
        	}
        	decrypted += string(indexToCharCode[origIndex])
    	} else {
        	decrypted += encChar
    	}
	}

	fmt.Println("\n\n\n\n" + "Decoded fingerprint:")
  	fmt.Println(decrypted);
}

func main() {
	args := os.Args
	if len(args) < 2 {
		fmt.Println("Usage:   " + args[0] + " sensor_data")
		fmt.Println("Example: " + args[0] + " 3;0;1;2048;888888.....")
		return;
	}

	payload := args[1]

	decrypt(payload)
}
