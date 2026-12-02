Add-Type -AssemblyName System.Drawing

$outDir = Join-Path $PSScriptRoot "..\build"
New-Item -ItemType Directory -Force -Path $outDir | Out-Null
$sizes = @(16, 24, 32, 48, 64, 128, 256)

function New-RoundRectPath([float]$x, [float]$y, [float]$w, [float]$h, [float]$r) {
    $path = New-Object System.Drawing.Drawing2D.GraphicsPath
    $d = $r * 2
    $path.AddArc($x, $y, $d, $d, 180, 90)
    $path.AddArc($x + $w - $d, $y, $d, $d, 270, 90)
    $path.AddArc($x + $w - $d, $y + $h - $d, $d, $d, 0, 90)
    $path.AddArc($x, $y + $h - $d, $d, $d, 90, 90)
    $path.CloseFigure()
    return $path
}

foreach ($size in $sizes) {
    $bmp = New-Object System.Drawing.Bitmap($size, $size, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
    $g.TextRenderingHint = [System.Drawing.Text.TextRenderingHint]::AntiAliasGridFit
    $g.Clear([System.Drawing.Color]::Transparent)
    $scale = $size / 256.0

    # Arka plan: koyu lacivert yuvarlatılmış kare.
    $pad = 6 * $scale
    $bgPath = New-RoundRectPath $pad $pad ($size - 2 * $pad) ($size - 2 * $pad) (58 * $scale)
    $bgBrush = New-Object System.Drawing.Drawing2D.LinearGradientBrush(
        (New-Object System.Drawing.PointF(0, 0)),
        (New-Object System.Drawing.PointF($size, $size)),
        [System.Drawing.Color]::FromArgb(255, 24, 34, 58),
        [System.Drawing.Color]::FromArgb(255, 7, 11, 20)
    )
    $g.FillPath($bgBrush, $bgPath)

    # İnce gradyan çerçeve.
    $borderPath = New-RoundRectPath ($pad + 3 * $scale) ($pad + 3 * $scale) ($size - 2 * $pad - 6 * $scale) ($size - 2 * $pad - 6 * $scale) (55 * $scale)
    $borderBrush = New-Object System.Drawing.Drawing2D.LinearGradientBrush(
        (New-Object System.Drawing.PointF(0, 0)),
        (New-Object System.Drawing.PointF($size, $size)),
        [System.Drawing.Color]::FromArgb(255, 91, 124, 250),
        [System.Drawing.Color]::FromArgb(255, 53, 224, 208)
    )
    $borderPen = New-Object System.Drawing.Pen($borderBrush, [Math]::Max(1.5, 6 * $scale))
    $g.DrawPath($borderPen, $borderPath)

    if ($size -ge 48) {
        # Açı parantezleri (tersine mühendislik / kod vurgusu).
        $bracketFont = New-Object System.Drawing.Font("Segoe UI", (66 * $scale), [System.Drawing.FontStyle]::Bold, [System.Drawing.GraphicsUnit]::Pixel)
        $bracketBrush = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::FromArgb(230, 53, 224, 208))
        $sf = New-Object System.Drawing.StringFormat
        $sf.Alignment = [System.Drawing.StringAlignment]::Center
        $sf.LineAlignment = [System.Drawing.StringAlignment]::Center
        $g.DrawString("<", $bracketFont, $bracketBrush, (New-Object System.Drawing.RectangleF((38 * $scale), (76 * $scale), (66 * $scale), (104 * $scale))), $sf)
        $g.DrawString(">", $bracketFont, $bracketBrush, (New-Object System.Drawing.RectangleF((152 * $scale), (76 * $scale), (66 * $scale), (104 * $scale))), $sf)

        # Beyaz R.
        $rFont = New-Object System.Drawing.Font("Segoe UI", (128 * $scale), [System.Drawing.FontStyle]::Bold, [System.Drawing.GraphicsUnit]::Pixel)
        $rBrush = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::White)
        $g.DrawString("R", $rFont, $rBrush, (New-Object System.Drawing.RectangleF(0, (54 * $scale), $size, (150 * $scale))), $sf)

        # Alt nokta (canlı/çalışıyor göstergesi).
        $dotBrush = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::FromArgb(255, 53, 224, 208))
        $dotSize = 17 * $scale
        $g.FillEllipse($dotBrush, (($size - $dotSize) / 2), (208 * $scale), $dotSize, $dotSize)
        $bracketFont.Dispose(); $bracketBrush.Dispose(); $sf.Dispose(); $rFont.Dispose(); $rBrush.Dispose(); $dotBrush.Dispose()
    } else {
        # Küçük boyutlarda sadece R.
        $rFont = New-Object System.Drawing.Font("Segoe UI", (132 * $scale), [System.Drawing.FontStyle]::Bold, [System.Drawing.GraphicsUnit]::Pixel)
        $rBrush = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::White)
        $sf = New-Object System.Drawing.StringFormat
        $sf.Alignment = [System.Drawing.StringAlignment]::Center
        $sf.LineAlignment = [System.Drawing.StringAlignment]::Center
        $g.DrawString("R", $rFont, $rBrush, (New-Object System.Drawing.RectangleF(0, 0, $size, $size)), $sf)
        $rFont.Dispose(); $rBrush.Dispose(); $sf.Dispose()
    }

    $file = Join-Path $outDir ("icon-{0}.png" -f $size)
    $bmp.Save($file, [System.Drawing.Imaging.ImageFormat]::Png)
    $g.Dispose()
    $bmp.Dispose()
    $bgPath.Dispose(); $bgBrush.Dispose(); $borderPath.Dispose(); $borderBrush.Dispose(); $borderPen.Dispose()
}
Write-Output "PNG ikonlar hazır: $outDir"
