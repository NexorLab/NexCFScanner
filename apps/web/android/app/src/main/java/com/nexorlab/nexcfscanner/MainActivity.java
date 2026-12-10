package com.nexorlab.nexcfscanner;

import android.os.Bundle;
import androidx.activity.EdgeToEdge;
import com.getcapacitor.BridgeActivity;

public class MainActivity extends BridgeActivity {

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        registerPlugin(NativeScannerPlugin.class);
        super.onCreate(savedInstanceState);
        NativeGeoIp.INSTANCE.initialize(getApplicationContext());
        EdgeToEdge.enable(this);
    }
}
