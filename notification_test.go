package hap

import (
	"sync"
	"testing"

	"github.com/brutella/hap/accessory"
)

func TestSendNotificationConcurrentValueUpdate(t *testing.T) {
	a := accessory.NewOutlet(accessory.Info{Name: "ABC"})
	c := a.Outlet.On

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 100; i++ {
			c.SetValue(i%2 == 0)
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 100; i++ {
			if err := sendNotification(a.A, c.C, nil); err != nil {
				t.Errorf("sendNotification failed: %v", err)
				return
			}
		}
	}()
	wg.Wait()
}
